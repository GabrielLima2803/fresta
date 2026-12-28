package domain

import (
	"net/netip"
	"strings"
	"testing"
)

func addr(value string) netip.Addr { return netip.MustParseAddr(value) }

func published(address string, port, containerPort uint16) PublishedPort {
	return PublishedPort{
		Protocol: TCP, Address: addr(address), Port: port,
		Container: Container{Name: "pg", Image: "postgres:16", Port: containerPort},
	}
}

func nobody(string) bool { return false }

func ufw(state FirewallState) Host { return Host{Firewall: Firewall{Name: UFW, State: state}} }

func firewalld(zones ...Zone) Host {
	return Host{Firewall: Firewall{Name: Firewalld, State: FirewallActive, Zones: zones}}
}

func process(address string, port uint16) []Endpoint {
	return MergeEndpoints([]Socket{{Address: addr(address), Port: port}}, nil)
}

func TestVeredito(t *testing.T) {
	container := func(address string) []Endpoint {
		return MergeEndpoints(nil, []PublishedPort{published(address, 5432, 5432)})
	}
	tests := map[string]struct {
		endpoints []Endpoint
		firewall  FirewallState
		want      Verdict
	}{
		"container passa por cima do UFW ativo":   {container("0.0.0.0"), FirewallActive, VerdictBypass},
		"container em uma interface também passa": {container("192.168.0.10"), FirewallActive, VerdictBypass},
		"container no localhost está protegido":   {container("127.0.0.1"), FirewallActive, VerdictLocal},
		"container sem UFW":                       {container("0.0.0.0"), FirewallInactive, VerdictOpen},
		"processo respeita o UFW ativo":           {process("0.0.0.0", 3000), FirewallActive, VerdictFiltered},
		"processo sem UFW":                        {process("::", 3000), FirewallAbsent, VerdictOpen},
		"processo no localhost IPv6":              {process("::1", 3000), FirewallAbsent, VerdictLocal},
		"UFW ilegível não vira protegido":         {process("0.0.0.0", 3000), FirewallUnknown, VerdictUnknown},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			findings := Assess(tt.endpoints, ufw(tt.firewall), nobody)
			if len(findings) != 1 || findings[0].Verdict != tt.want {
				t.Errorf("achados = %+v, esperado %s", findings, tt.want)
			}
		})
	}
}

func TestMergeNaoContaDockerProxyDuasVezes(t *testing.T) {
	sockets := []Socket{
		{Address: addr("0.0.0.0"), Port: 5432},
		{Address: addr("::"), Port: 5432},
	}
	ports := []PublishedPort{published("0.0.0.0", 5432, 5432), published("::", 5432, 5432)}

	endpoints := MergeEndpoints(sockets, ports)
	if len(endpoints) != 1 || endpoints[0].Container == nil || len(endpoints[0].Addresses) != 2 {
		t.Errorf("endpoints = %+v", endpoints)
	}
}

func TestMergeMantemProcessoNaMesmaPortaEmOutroEndereco(t *testing.T) {
	endpoints := MergeEndpoints(
		[]Socket{{Address: addr("0.0.0.0"), Port: 5432}},
		[]PublishedPort{published("127.0.0.1", 5432, 5432)},
	)
	if len(endpoints) != 2 {
		t.Errorf("um container no localhost não pode esconder um processo exposto: %+v", endpoints)
	}
}

func TestConfiancaNaoValeParaOutroAlcanceNemOutraImagem(t *testing.T) {
	id := func(port PublishedPort) string { return MergeEndpoints(nil, []PublishedPort{port})[0].ID() }
	trusted := id(published("10.8.0.1", 5432, 5432))

	if id(published("0.0.0.0", 5432, 5432)) == trusted {
		t.Error("abrir para todas as interfaces precisa alertar de novo")
	}
	other := published("10.8.0.1", 5432, 5432)
	other.Container.Image = "malicioso:latest"
	if id(other) == trusted {
		t.Error("outra imagem com o mesmo nome precisa alertar de novo")
	}
}

func TestServicoUsaPortaDeDentroDoContainer(t *testing.T) {
	endpoint := MergeEndpoints(nil, []PublishedPort{published("0.0.0.0", 15432, 5432)})[0]
	if service := IdentifyService(endpoint); service.Name != "PostgreSQL" || service.Risk != RiskHigh {
		t.Errorf("serviço = %+v", service)
	}
}

func TestCorrecao(t *testing.T) {
	port := published("0.0.0.0", 15432, 5432)
	fixOf := func(port PublishedPort) *Fix {
		return Assess(MergeEndpoints(nil, []PublishedPort{port}), ufw(FirewallActive), nobody)[0].Fix
	}

	if got := fixOf(port).Snippet; got != "-p 127.0.0.1:15432:5432" {
		t.Errorf("docker run: %q", got)
	}
	port.Container.ComposeService = "db"
	if got := fixOf(port); got.Snippet != `- "127.0.0.1:15432:5432"` || !strings.Contains(got.Summary, "db") {
		t.Errorf("compose: %+v", got)
	}
	port.Protocol = UDP
	if got := fixOf(port).Snippet; got != `- "127.0.0.1:15432:5432/udp"` {
		t.Errorf("udp: %q", got)
	}
}

func TestTrechoParaCopiarNuncaContemTextoDoContainer(t *testing.T) {
	port := published("0.0.0.0", 5432, 5432)
	port.Container = Container{Name: "$(id)", Image: "$(id)", ComposeService: "$(id)", Port: 5432}
	fix := Assess(MergeEndpoints(nil, []PublishedPort{port}), ufw(FirewallActive), nobody)[0].Fix
	if strings.Contains(fix.Snippet, "$(id)") {
		t.Errorf("trecho com texto externo: %q", fix.Snippet)
	}
}

func TestOrdemPorUrgencia(t *testing.T) {
	redis := published("0.0.0.0", 6379, 6379)
	endpoints := MergeEndpoints(
		[]Socket{{Address: addr("127.0.0.1"), Port: 1}},
		[]PublishedPort{published("0.0.0.0", 5432, 5432), redis},
	)
	findings := Assess(endpoints, ufw(FirewallActive), nobody)
	if findings[0].Service.Name != "Redis" || findings[2].Verdict != VerdictLocal {
		t.Errorf("ordem = %+v", findings)
	}
}

func TestStatusEFailOn(t *testing.T) {
	assess := func(isTrusted func(string) bool) []Finding {
		return Assess(MergeEndpoints(nil, []PublishedPort{published("0.0.0.0", 5432, 5432)}), ufw(FirewallActive), isTrusted)
	}
	everybody := func(string) bool { return true }
	tests := map[string]struct {
		report    Report
		want      Status
		failsHigh bool
	}{
		"exposta":                    {Report{Findings: assess(nobody)}, StatusExposed, true},
		"confiável":                  {Report{Findings: assess(everybody)}, StatusTrusted, false},
		"vazia":                      {Report{}, StatusSafe, false},
		"incompleta não é segura":    {Report{Incomplete: []string{"x"}}, StatusUnknown, true},
		"exposta vence a incompleta": {Report{Findings: assess(nobody), Incomplete: []string{"x"}}, StatusExposed, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := tt.report.Status(); got != tt.want {
				t.Errorf("Status() = %s, esperado %s", got, tt.want)
			}
			if got := tt.report.Fails(RiskHigh); got != tt.failsHigh {
				t.Errorf("Fails(high) = %v", got)
			}
		})
	}
	if (Report{Findings: assess(nobody)}).Fails(RiskCritical) {
		t.Error("um risco alto não deveria reprovar com --fail-on critical")
	}
}
