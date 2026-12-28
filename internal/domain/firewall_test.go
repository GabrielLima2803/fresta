package domain

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// fedora é a zona padrão do Fedora Workstation.
func fedora() Zone {
	return Zone{Name: "FedoraWorkstation", Open: []PortRange{{TCP, 22, 22}, {TCP, 1025, 65535}}}
}

func TestVereditoPelasRegrasDoFirewalld(t *testing.T) {
	blocked := fedora()
	blocked.Blocked = []PortRange{{TCP, 5432, 5432}}
	unread := Zone{Name: "lan", HasUnreadRules: true}
	udpOnly := Zone{Name: "udp", Open: []PortRange{{UDP, 1, 65535}}}

	tests := map[string]struct {
		zones []Zone
		port  uint16
		want  Verdict
	}{
		"faixa da zona libera":                     {[]Zone{fedora()}, 5432, VerdictAllowed},
		"fora da faixa bloqueia":                   {[]Zone{fedora()}, 631, VerdictBlocked},
		"bloqueio vence a faixa":                   {[]Zone{blocked}, 5432, VerdictBlocked},
		"liberar UDP não libera TCP":               {[]Zone{udpOnly}, 5432, VerdictBlocked},
		"zona que aceita tudo":                     {[]Zone{{Name: "trusted", AcceptsAll: true}}, 1, VerdictAllowed},
		"basta uma zona liberar":                   {[]Zone{{Name: "drop"}, fedora()}, 5432, VerdictAllowed},
		"regra não lida não vira bloqueio":         {[]Zone{unread}, 5432, VerdictUnknown},
		"liberação certa vence a regra não lida":   {[]Zone{unread, fedora()}, 5432, VerdictAllowed},
		"regras ilegíveis não viram \"protegida\"": {nil, 5432, VerdictUnknown},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			finding := Assess(process("0.0.0.0", tt.port), firewalld(tt.zones...), nobody)[0]
			if finding.Verdict != tt.want {
				t.Errorf("veredito = %s, esperado %s", finding.Verdict, tt.want)
			}
			if finding.IsExposed() != (tt.want != VerdictBlocked) {
				t.Errorf("exposta = %v com veredito %s", finding.IsExposed(), finding.Verdict)
			}
		})
	}
}

func TestDockerIgnoraFirewalld(t *testing.T) {
	endpoints := MergeEndpoints(nil, []PublishedPort{published("0.0.0.0", 80, 80)})
	host := firewalld(fedora())
	if got := Assess(endpoints, host, nobody)[0].Verdict; got != VerdictBypass {
		t.Errorf("veredito = %s", got)
	}
}

func TestRedirecionamentoVenceOBloqueio(t *testing.T) {
	zone := Zone{Name: "public", Blocked: []PortRange{{TCP, 5432, 5432}}, Forwarded: []PortRange{{TCP, 5432, 5432}}}
	got := Assess(process("0.0.0.0", 5432), firewalld(zone), nobody)[0]
	if got.Verdict != VerdictAllowed || got.Fix.Snippet != "" {
		t.Errorf("veredito = %s, correção = %+v; bloquear a porta não adiantaria", got.Verdict, got.Fix)
	}
}

func TestEnderecoDaVPN(t *testing.T) {
	host := firewalld(Zone{Name: "public"})
	host.VPNAddresses = []netip.Addr{addr("100.69.0.1")}
	if got := Assess(process("100.69.0.1", 443), host, nobody)[0]; got.Verdict != VerdictVPN || !got.IsExposed() {
		t.Errorf("achado = %+v", got)
	}
	if got := Assess(process("0.0.0.0", 443), host, nobody)[0].Verdict; got != VerdictBlocked {
		t.Errorf("em todas as interfaces, vale o firewall: %s", got)
	}
}

func TestCorrecaoNoFirewalld(t *testing.T) {
	fixWith := func(zone Zone) *Fix {
		return Assess(process("0.0.0.0", 5432), firewalld(zone), nobody)[0].Fix
	}
	want := `sudo firewall-cmd --zone=FedoraWorkstation --add-rich-rule='rule port port="5432" protocol="tcp" reject'`
	if got := fixWith(fedora()).Snippet; got != want+"\n"+want+" --permanent" {
		t.Errorf("trecho = %q", got)
	}

	malicious := fedora()
	malicious.Name = "x;$(id)"
	policy := fedora()
	policy.IsPolicy = true
	for _, zone := range []Zone{malicious, policy} {
		if got := fixWith(zone).Snippet; got != "" {
			t.Errorf("não deveria sugerir comando para %q: %q", zone.Name, got)
		}
	}
}

func TestAvisaSobreZonaPermissiva(t *testing.T) {
	notices := firewalld(fedora(), Zone{Name: "public", Open: []PortRange{{TCP, 22, 22}}}).Firewall.Notices()
	if len(notices) != 1 || !strings.Contains(notices[0], "FedoraWorkstation libera 64512") {
		t.Errorf("avisos = %q", notices)
	}
	if notices := ufw(FirewallActive).Firewall.Notices(); slices.Contains(notices, "") || len(notices) > 0 {
		t.Errorf("avisos = %q", notices)
	}
}
