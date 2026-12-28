package collector

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

// variant é um valor "v" do D-Bus no JSON do busctl.
type variant[T any] struct {
	Data T `json:"data"`
}

// portSettings é o que zonas, políticas e serviços têm em comum. O firewalld
// omite os campos vazios.
type portSettings struct {
	Ports       variant[[][2]string] `json:"ports"`
	SourcePorts variant[[][2]string] `json:"source_ports"`
	Protocols   variant[[]string]    `json:"protocols"`
}

type ruleSettings struct {
	portSettings
	Target       variant[string]      `json:"target"`
	Services     variant[[]string]    `json:"services"`
	ForwardPorts variant[[][4]string] `json:"forward_ports"`
	// O mesmo campo tem um nome nas zonas e outro nas políticas.
	ZoneRules   variant[[]string] `json:"rules_str"`
	PolicyRules variant[[]string] `json:"rich_rules"`
}

type serviceSettings struct {
	portSettings
	Includes variant[[]string] `json:"includes"`
}

func (r ruleReader) toZone(name string, settings ruleSettings) (domain.Zone, error) {
	zone := domain.Zone{Name: safeText(name), AcceptsAll: settings.Target.Data == "ACCEPT"}

	open, err := settings.openRanges()
	if err != nil {
		return zone, err
	}
	fromServices, err := r.serviceRanges(settings.Services.Data)
	if err != nil {
		return zone, err
	}
	forwarded, err := forwardedRanges(settings.ForwardPorts.Data)
	if err != nil {
		return zone, err
	}
	zone.Open = append(open, fromServices...)
	zone.Forwarded = forwarded

	for _, rule := range append(settings.ZoneRules.Data, settings.PolicyRules.Data...) {
		if blocked, ok := parseBlockRule(rule); ok {
			zone.Blocked = append(zone.Blocked, blocked)
		} else if mayOpenPort(rule) {
			zone.HasUnreadRules = true
		}
	}
	return zone, nil
}

func (s portSettings) openRanges() ([]domain.PortRange, error) {
	var ranges []domain.PortRange
	for _, port := range s.Ports.Data {
		parsed, err := parseRange(port[0], port[1])
		if err != nil {
			return nil, err
		}
		ranges = append(ranges, parsed)
	}
	// Liberar pela porta de origem libera tudo: quem conecta escolhe a dele.
	for _, port := range s.SourcePorts.Data {
		ranges = append(ranges, everyPort(port[1]))
	}
	for _, protocol := range s.Protocols.Data {
		ranges = append(ranges, everyPort(protocol))
	}
	return ranges, nil
}

// serviceRanges segue os includes: "samba" traz as portas de "samba-client".
func (r ruleReader) serviceRanges(names []string) ([]domain.PortRange, error) {
	var ranges []domain.PortRange
	seen := map[string]bool{}
	pending := append([]string{}, names...)
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		if seen[name] {
			continue
		}
		seen[name] = true

		var service serviceSettings
		if err := r.call(&service, firewalldBus, "getServiceSettings2", "s", name); err != nil {
			return nil, err
		}
		open, err := service.openRanges()
		if err != nil {
			return nil, err
		}
		ranges = append(ranges, open...)
		pending = append(pending, service.Includes.Data...)
	}
	return ranges, nil
}

// forwardedRanges devolve os destinos dos redirecionamentos: porta, protocolo,
// porta de destino e endereço de destino.
//
// O endereço é ignorado de propósito: ele pode ser desta máquina, e na dúvida a
// porta conta como alcançável.
func forwardedRanges(forwards [][4]string) ([]domain.PortRange, error) {
	var ranges []domain.PortRange
	for _, forward := range forwards {
		port, protocol, toPort := forward[0], forward[1], forward[2]
		parsed, err := parseRange(cmp.Or(toPort, port), protocol)
		if err != nil {
			return nil, err
		}
		ranges = append(ranges, parsed)
	}
	return ranges, nil
}

// toProtocol aceita as outras grafias que o firewalld aceita: "TCP" e o número.
func toProtocol(value string) domain.Protocol {
	switch number, _ := strconv.Atoi(value); number {
	case syscall.IPPROTO_TCP:
		return domain.TCP
	case syscall.IPPROTO_UDP:
		return domain.UDP
	}
	return domain.Protocol(strings.ToLower(value))
}

func everyPort(protocol string) domain.PortRange {
	return domain.PortRange{Protocol: toProtocol(protocol), First: 0, Last: 65535}
}

// parseRange lê "22" ou "1025-65535".
func parseRange(ports, protocol string) (domain.PortRange, error) {
	if ports == "" {
		return everyPort(protocol), nil
	}
	start, end, isRange := strings.Cut(ports, "-")
	if !isRange {
		end = start
	}
	first, err := parsePort(start)
	if err != nil {
		return domain.PortRange{}, fmt.Errorf("porta inesperada no firewalld: %w", err)
	}
	last, err := parsePort(end)
	if err != nil {
		return domain.PortRange{}, fmt.Errorf("porta inesperada no firewalld: %w", err)
	}
	return domain.PortRange{Protocol: toProtocol(protocol), First: first, Last: last}, nil
}

// Só bloqueios que valem para qualquer origem, em IPv4 e IPv6. Com family, source
// ou priority, a regra pode não valer para todo mundo.
var blockRule = regexp.MustCompile(`^rule port port="([0-9-]+)" protocol="(tcp|udp)" (?:reject|drop)$`)

func parseBlockRule(rule string) (domain.PortRange, bool) {
	match := blockRule.FindStringSubmatch(rule)
	if match == nil {
		return domain.PortRange{}, false
	}
	parsed, err := parseRange(match[1], match[2])
	return parsed, err == nil
}

// mayOpenPort é pessimista: só descarta o que com certeza não libera TCP nem UDP.
func mayOpenPort(rule string) bool {
	if strings.Contains(rule, " icmp-type ") || strings.Contains(rule, " icmp-block ") {
		return false
	}
	return strings.Contains(rule, " accept") || strings.Contains(rule, " forward-port ")
}
