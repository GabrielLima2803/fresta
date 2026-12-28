package domain

import (
	"cmp"
	"net/netip"
	"slices"
)

type Verdict string

const (
	// VerdictLocal: só a própria máquina alcança.
	VerdictLocal Verdict = "local"
	// VerdictFiltered: as regras do UFW valem para esta porta, mas não dá para lê-las.
	VerdictFiltered Verdict = "filtered"
	// VerdictBlocked: as regras do firewalld recusam conexões nesta porta.
	VerdictBlocked Verdict = "blocked"
	// VerdictAllowed: o firewall está ativo, e uma regra dele libera esta porta.
	VerdictAllowed Verdict = "allowed"
	// VerdictBypass: o firewall está ativo, mas não vale para portas do Docker.
	VerdictBypass Verdict = "bypass"
	// VerdictVPN: só atende no endereço da Tailscale.
	VerdictVPN Verdict = "vpn"
	// VerdictOpen: exposta e sem firewall ativo.
	VerdictOpen Verdict = "open"
	// VerdictUnknown: exposta, e não deu para saber se o firewall protege.
	VerdictUnknown Verdict = "unknown"
)

var exposedVerdicts = []Verdict{VerdictAllowed, VerdictBypass, VerdictVPN, VerdictOpen, VerdictUnknown}

type Finding struct {
	ID       string
	Endpoint Endpoint
	Service  Service
	Verdict  Verdict
	// Zones são as zonas do firewall que liberam a porta.
	Zones   []Zone
	Trusted bool
	Fix     *Fix
}

// IsExposed inclui VerdictUnknown: na dúvida, a porta conta como exposta.
func (f Finding) IsExposed() bool {
	return slices.Contains(exposedVerdicts, f.Verdict)
}

func (f Finding) NeedsAttention() bool {
	return f.IsExposed() && !f.Trusted
}

// Host é o que decide se uma porta da máquina é alcançável de fora.
type Host struct {
	Firewall Firewall
	// VPNAddresses são os endereços desta máquina na Tailscale.
	VPNAddresses []netip.Addr
}

func (h Host) judge(endpoint Endpoint) (Verdict, []Zone) {
	firewall := h.Firewall
	switch {
	case endpoint.IsLocal():
		return VerdictLocal, nil
	case endpoint.Container == nil && h.isVPNOnly(endpoint):
		return VerdictVPN, nil
	case firewall.State == FirewallInactive || firewall.State == FirewallAbsent:
		return VerdictOpen, nil
	case firewall.State == FirewallUnknown:
		if endpoint.Container != nil {
			return VerdictOpen, nil
		}
		return VerdictUnknown, nil
	case endpoint.Container != nil && !firewall.FiltersContainers:
		return VerdictBypass, nil
	case firewall.Name == UFW:
		return VerdictFiltered, nil
	default:
		return firewall.judge(endpoint.Protocol, endpoint.Port)
	}
}

// isVPNOnly vem antes do firewall de propósito: a Tailscale entrega algumas
// conexões direto ao processo dela, sem passar pelas regras do kernel.
func (h Host) isVPNOnly(endpoint Endpoint) bool {
	return !slices.ContainsFunc(endpoint.Addresses, func(address netip.Addr) bool {
		return !slices.Contains(h.VPNAddresses, address)
	})
}

// Assess transforma endpoints em achados, com os mais urgentes primeiro.
func Assess(endpoints []Endpoint, host Host, isTrusted func(id string) bool) []Finding {
	findings := make([]Finding, 0, len(endpoints))
	for _, endpoint := range endpoints {
		verdict, zones := host.judge(endpoint)
		id := endpoint.ID()
		finding := Finding{
			ID:       id,
			Endpoint: endpoint,
			Service:  IdentifyService(endpoint),
			Verdict:  verdict,
			Zones:    zones,
			Trusted:  isTrusted(id),
		}
		finding.Fix = recommendFix(finding, host.Firewall)
		findings = append(findings, finding)
	}
	slices.SortStableFunc(findings, compareUrgency)
	return findings
}

func compareUrgency(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(urgencyGroup(a), urgencyGroup(b)),
		cmp.Compare(slices.Index(riskOrder, b.Service.Risk), slices.Index(riskOrder, a.Service.Risk)),
	)
}

func urgencyGroup(finding Finding) int {
	switch {
	case finding.NeedsAttention():
		return 0
	case finding.IsExposed():
		return 1
	case finding.Verdict == VerdictFiltered || finding.Verdict == VerdictBlocked:
		return 2
	default:
		return 3
	}
}
