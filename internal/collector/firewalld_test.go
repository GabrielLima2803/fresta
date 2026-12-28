package collector

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

// Respostas reais do busctl com firewalld 2.3.2 no Fedora 42, sem as descrições.
const (
	fedoraZone    = `{"type":"a{sv}","data":[{"target":{"type":"s","data":"default"},"services":{"type":"as","data":["ssh","samba-client"]},"ports":{"type":"a(ss)","data":[["1025-65535","udp"],["1025-65535","tcp"]]},"masquerade":{"type":"b","data":false}}]}`
	hostIPv6      = `{"type":"a{sv}","data":[{"target":{"type":"s","data":"CONTINUE"},"rich_rules":{"type":"as","data":["rule family=\"ipv6\" icmp-type name=\"redirect\" accept"]}}]}`
	emptySettings = `{"type":"a{sv}","data":[{"target":{"type":"s","data":"default"}}]}`
)

// fakeBus responde pela combinação de método e argumento.
func fakeBus(overrides map[string]string) func(context.Context, ...string) ([]byte, error) {
	replies := map[string]string{
		"getDefaultZone":                     `{"type":"s","data":["FedoraWorkstation"]}`,
		"getActiveZones":                     `{"type":"a{sa{sas}}","data":[{"FedoraWorkstation":{"interfaces":["wlp3s0"],"sources":[]},"docker":{"interfaces":["br-0e78ee6db646","docker0"],"sources":[]}}]}`,
		"getZoneSettings2 FedoraWorkstation": fedoraZone,
		"getServiceSettings2 ssh":            `{"type":"a{sv}","data":[{"ports":{"type":"a(ss)","data":[["22","tcp"]]}}]}`,
		"getServiceSettings2 samba-client":   `{"type":"a{sv}","data":[{"ports":{"type":"a(ss)","data":[["138","udp"]]},"includes":{"type":"as","data":["netbios-ns"]}}]}`,
		"getServiceSettings2 netbios-ns":     `{"type":"a{sv}","data":[{"ports":{"type":"a(ss)","data":[["137","udp"]]}}]}`,
		"getActivePolicies":                  `{"type":"a{sa{sas}}","data":[{"allow-host-ipv6":{"ingress_zones":["ANY"],"egress_zones":["HOST"]},"docker-forwarding":{"ingress_zones":["ANY"],"egress_zones":["docker"]}}]}`,
		"getPolicySettings allow-host-ipv6":  hostIPv6,
		"StrictForwardPorts":                 `{"type":"s","data":"no"}`,
	}
	for key, reply := range overrides {
		replies[key] = reply
	}
	return func(_ context.Context, args ...string) ([]byte, error) {
		key := args[len(args)-1]
		if args[0] == "call" {
			key = args[4]
			if len(args) > 5 {
				key += " " + args[6]
			}
		}
		reply, ok := replies[key]
		if !ok {
			return nil, errors.New("consulta inesperada: " + key)
		}
		return []byte(reply), nil
	}
}

func runningFirewalld(t *testing.T, overrides map[string]string) Firewalld {
	t.Helper()
	proc := fakeProc(t)
	fakeProcess(t, proc.Root, processFixture{"20", firewalldName, "0", "firewalld"})
	binary := filepath.Join(t.TempDir(), "firewalld")
	writeFile(t, binary, "")
	return Firewalld{
		BinaryPath: binary, Proc: proc, Query: fakeBus(overrides),
		Interfaces: func() ([]string, error) { return []string{"wlp3s0", "tailscale0", "docker0", "br-0e78ee6db646"}, nil },
	}
}

func TestFirewalldLeAsRegras(t *testing.T) {
	got, err := runningFirewalld(t, nil).State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := domain.Firewall{
		Name: domain.Firewalld, State: domain.FirewallActive,
		Zones: []domain.Zone{
			{Name: "FedoraWorkstation", Open: []domain.PortRange{
				{Protocol: domain.UDP, First: 1025, Last: 65535},
				{Protocol: domain.TCP, First: 1025, Last: 65535},
				{Protocol: domain.TCP, First: 22, Last: 22},
				{Protocol: domain.UDP, First: 138, Last: 138},
				{Protocol: domain.UDP, First: 137, Last: 137},
			}},
			{Name: "allow-host-ipv6", IsPolicy: true},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("State() = %+v\nesperado %+v", got, want)
	}
}

func TestFirewalldZonasPorOndeSeChega(t *testing.T) {
	tests := map[string]struct{ active, want string }{
		"interface sem zona usa a padrão": {`{}`, "FedoraWorkstation"},
		"zona por origem também conta": {
			`{"home":{"interfaces":[],"sources":["10.0.0.0/8"]}}`, "FedoraWorkstation home",
		},
		"interface em outra zona": {`{"home":{"interfaces":["wlp3s0"],"sources":[]}}`, "FedoraWorkstation home"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			firewall, err := runningFirewalld(t, map[string]string{
				"getActiveZones":        `{"data":[` + tt.active + `]}`,
				"getZoneSettings2 home": emptySettings,
				"getActivePolicies":     `{"data":[{}]}`,
			}).State(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, zone := range firewall.Zones {
				names = append(names, zone.Name)
			}
			if got := strings.Join(names, " "); got != tt.want {
				t.Errorf("zonas = %q, esperado %q", got, tt.want)
			}
		})
	}
}

func TestFirewalldIlegivelContinuaAtivoEAvisa(t *testing.T) {
	tests := map[string]string{
		"JSON inválido":  `{`,
		"sem dados":      `{"data":[]}`,
		"porta inválida": `{"data":[{"ports":{"data":[["x","tcp"]]}}]}`,
	}
	for name, reply := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := runningFirewalld(t, map[string]string{"getZoneSettings2 FedoraWorkstation": reply}).State(context.Background())
			if err == nil || got.State != domain.FirewallActive || len(got.Zones) > 0 {
				t.Errorf("State() = %+v, %v", got, err)
			}
		})
	}
}

func TestFirewalldParadoNaoEConsultado(t *testing.T) {
	firewalld := runningFirewalld(t, nil)
	firewalld.Proc = fakeProc(t)
	firewalld.Query = func(context.Context, ...string) ([]byte, error) {
		t.Error("não deveria consultar o D-Bus com o firewalld parado")
		return nil, nil
	}
	if got, err := firewalld.State(context.Background()); err != nil || got.State != domain.FirewallInactive {
		t.Errorf("State() = %+v, %v", got, err)
	}
}

func TestRegrasAvancadas(t *testing.T) {
	tests := map[string]struct {
		rule            string
		blocks, mayOpen bool
	}{
		"a correção sugerida é reconhecida": {rule: domain.BlockRule(domain.TCP, 5432), blocks: true},
		"drop de uma faixa":                 {rule: `rule port port="5000-6000" protocol="udp" drop`, blocks: true},
		"bloqueio só em IPv4 não basta":     {rule: `rule family="ipv4" port port="5432" protocol="tcp" reject`},
		"bloqueio de uma origem não basta":  {rule: `rule family="ipv4" source address="10.0.0.1" port port="1" protocol="tcp" drop`},
		"liberação por origem":              {rule: `rule family="ipv4" source address="10.0.0.0/8" accept`, mayOpen: true},
		"redirecionamento":                  {rule: `rule family="ipv4" forward-port port="80" protocol="tcp" to-port="8080"`, mayOpen: true},
		"ICMP não abre portas":              {rule: `rule icmp-type name="redirect" accept`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			zone, err := ruleReader{}.toZone("z", ruleSettings{ZoneRules: variant[[]string]{Data: []string{tt.rule}}})
			if err != nil || (len(zone.Blocked) == 1) != tt.blocks || zone.HasUnreadRules != tt.mayOpen {
				t.Errorf("zona = %+v, err = %v", zone, err)
			}
		})
	}
}

func TestRedirecionamentoEPortaDeOrigemContamComoLiberados(t *testing.T) {
	var settings ruleSettings
	settings.ForwardPorts.Data = [][4]string{{"80", "tcp", "8080", ""}, {"443", "tcp", "8443", "10.0.0.2"}}
	settings.SourcePorts.Data = [][2]string{{"53", "udp"}}
	zone, err := ruleReader{}.toZone("z", settings)
	want := []domain.PortRange{
		{Protocol: domain.UDP, First: 0, Last: 65535},
		{Protocol: domain.TCP, First: 80, Last: 80},
		{Protocol: domain.TCP, First: 8080, Last: 8080},
		{Protocol: domain.TCP, First: 443, Last: 443},
	}
	if err != nil || !reflect.DeepEqual(zone.Open, want) {
		t.Errorf("liberadas = %+v, err = %v", zone.Open, err)
	}
}

func TestStrictForwardPortsSemRespostaMantemOAlerta(t *testing.T) {
	tests := map[string]struct {
		reply string
		want  bool
	}{
		"ligado":     {`{"type":"s","data":"yes"}`, true},
		"desligado":  {`{"type":"s","data":"no"}`, false},
		"sem acesso": {``, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := runningFirewalld(t, map[string]string{"StrictForwardPorts": tt.reply}).State(context.Background())
			if err != nil || got.FiltersContainers != tt.want {
				t.Errorf("FiltersContainers = %v, err = %v", got.FiltersContainers, err)
			}
		})
	}
}
