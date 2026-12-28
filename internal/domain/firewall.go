package domain

import (
	"fmt"
	"slices"
)

type FirewallState string

const (
	FirewallActive   FirewallState = "active"
	FirewallInactive FirewallState = "inactive"
	FirewallAbsent   FirewallState = "absent"
	FirewallUnknown  FirewallState = "unknown"
)

type FirewallName string

const (
	FirewallNone FirewallName = "none"
	UFW          FirewallName = "ufw"
	Firewalld    FirewallName = "firewalld"
)

// Firewall é o que deu para descobrir sem root.
type Firewall struct {
	Name  FirewallName
	State FirewallState
	// Zones são as regras de entrada que valem para quem vem de fora. Só o
	// firewalld as mostra sem root, e nem sempre: vazio com o firewall ativo quer dizer "não sei".
	Zones []Zone
}

// Zone é um conjunto de regras de entrada: uma zona ou uma política do firewalld.
type Zone struct {
	Name     string
	IsPolicy bool
	// AcceptsAll: o que não tem regra é aceito, em vez de recusado.
	AcceptsAll bool
	Open       []PortRange
	Blocked    []PortRange
	// Forwarded são destinos de redirecionamentos. Quem chega por um deles não
	// passa pelos bloqueios da porta de destino.
	Forwarded []PortRange
	// HasUnreadRules: há regras avançadas que poderiam abrir portas e que o
	// Fresta não interpreta.
	HasUnreadRules bool
}

type PortRange struct {
	Protocol    Protocol
	First, Last uint16
}

func (r PortRange) contains(protocol Protocol, port uint16) bool {
	return r.Protocol == protocol && r.First <= port && port <= r.Last
}

func anyContains(ranges []PortRange, protocol Protocol, port uint16) bool {
	return slices.ContainsFunc(ranges, func(r PortRange) bool { return r.contains(protocol, port) })
}

// judge diz o que a zona faz com a porta. No firewalld, uma recusa explícita
// vence a liberação da mesma zona, mas não um redirecionamento.
func (z Zone) judge(protocol Protocol, port uint16) Verdict {
	isBlocked := anyContains(z.Blocked, protocol, port)
	switch {
	case anyContains(z.Forwarded, protocol, port):
		return VerdictAllowed
	case !isBlocked && (z.AcceptsAll || anyContains(z.Open, protocol, port)):
		return VerdictAllowed
	case z.HasUnreadRules:
		return VerdictUnknown
	default:
		return VerdictBlocked
	}
}

// judge aplica todas as zonas, porque basta uma liberar para a porta ficar
// alcançável. Também devolve as que liberam.
func (f Firewall) judge(protocol Protocol, port uint16) (Verdict, []Zone) {
	if len(f.Zones) == 0 {
		return VerdictUnknown, nil
	}
	verdict := VerdictBlocked
	var opening []Zone
	for _, zone := range f.Zones {
		switch zone.judge(protocol, port) {
		case VerdictAllowed:
			opening = append(opening, zone)
		case VerdictUnknown:
			verdict = VerdictUnknown
		}
	}
	if len(opening) > 0 {
		return VerdictAllowed, opening
	}
	return verdict, nil
}

const (
	lastPort = 65535
	// Um serviço libera algumas portas; milhares é sinal de zona permissiva.
	permissiveZonePorts = 10_000
)

// Notices avisa sobre zonas que liberam quase tudo. É o caso do padrão do Fedora
// Workstation: firewall ativo, mas aberto da porta 1025 em diante.
func (f Firewall) Notices() []string {
	notices := []string{}
	for _, zone := range f.Zones {
		if open := zone.countOpenTCP(); open >= permissiveZonePorts {
			notices = append(notices, fmt.Sprintf(
				"A zona %s libera %d das %d portas TCP: nelas, o firewall não bloqueia nada.",
				zone.Name, open, lastPort))
		}
	}
	return notices
}

func (z Zone) countOpenTCP() int {
	count := 0
	for port := 1; port <= lastPort; port++ {
		if z.judge(TCP, uint16(port)) == VerdictAllowed {
			count++
		}
	}
	return count
}
