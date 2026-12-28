package domain

import (
	"cmp"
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

type Verdict string

const (
	// VerdictLocal: só a própria máquina alcança.
	VerdictLocal Verdict = "local"
	// VerdictFiltered: as regras do UFW valem para esta porta.
	VerdictFiltered Verdict = "filtered"
	// VerdictBypass: o UFW está ativo, mas o Docker desvia o tráfego antes dele.
	VerdictBypass Verdict = "bypass"
	// VerdictOpen: exposta e sem UFW ativo.
	VerdictOpen Verdict = "open"
	// VerdictUnknown: exposta, e não deu para saber se o UFW está ativo.
	VerdictUnknown Verdict = "unknown"
)

type Finding struct {
	ID       string
	Endpoint Endpoint
	Service  Service
	Verdict  Verdict
	Trusted  bool
	Fix      *Fix
}

// IsExposed inclui VerdictUnknown: na dúvida, a porta conta como exposta.
func (f Finding) IsExposed() bool {
	return f.Verdict == VerdictBypass || f.Verdict == VerdictOpen || f.Verdict == VerdictUnknown
}

func (f Finding) NeedsAttention() bool {
	return f.IsExposed() && !f.Trusted
}

func judge(endpoint Endpoint, firewall FirewallState) Verdict {
	if endpoint.IsLocal() {
		return VerdictLocal
	}
	if endpoint.Container != nil {
		if firewall == FirewallActive {
			return VerdictBypass
		}
		return VerdictOpen
	}
	switch firewall {
	case FirewallActive:
		return VerdictFiltered
	case FirewallInactive, FirewallAbsent:
		return VerdictOpen
	default:
		return VerdictUnknown
	}
}

// Assess transforma endpoints em achados, com os mais urgentes primeiro.
func Assess(endpoints []Endpoint, firewall FirewallState, isTrusted func(id string) bool) []Finding {
	findings := make([]Finding, 0, len(endpoints))
	for _, endpoint := range endpoints {
		verdict := judge(endpoint, firewall)
		id := endpoint.ID()
		findings = append(findings, Finding{
			ID:       id,
			Endpoint: endpoint,
			Service:  IdentifyService(endpoint),
			Verdict:  verdict,
			Trusted:  isTrusted(id),
			Fix:      recommendFix(endpoint, verdict, firewall),
		})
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
	case finding.Verdict == VerdictFiltered:
		return 2
	default:
		return 3
	}
}

// Fix é a correção sugerida. Snippet é o trecho pronto para copiar e só contém
// texto fixo e números: nomes de container nunca viram comando.
type Fix struct {
	Summary string
	Snippet string
}

func recommendFix(endpoint Endpoint, verdict Verdict, firewall FirewallState) *Fix {
	switch {
	case verdict == VerdictLocal || verdict == VerdictFiltered:
		return nil
	case endpoint.Container != nil:
		return containerFix(endpoint)
	case verdict == VerdictUnknown:
		return &Fix{
			Summary: "Não deu para ler o estado do UFW. Confira se ele está ativo.",
			Snippet: "sudo ufw status verbose",
		}
	case firewall == FirewallInactive:
		return &Fix{
			Summary: "Configure o serviço para escutar em 127.0.0.1 ou ative o UFW, que por padrão bloqueia conexões de entrada.",
			Snippet: "sudo ufw enable",
		}
	default:
		return &Fix{Summary: "Configure o serviço para escutar em 127.0.0.1 ou instale um firewall."}
	}
}

func containerFix(endpoint Endpoint) *Fix {
	mapping := fmt.Sprintf("127.0.0.1:%d:%d", endpoint.Port, endpoint.Container.Port)
	if endpoint.Protocol == UDP {
		mapping += "/udp"
	}
	if service := endpoint.Container.ComposeService; service != "" {
		return &Fix{
			Summary: fmt.Sprintf("Em ports: do serviço %q no arquivo do Compose, use esta linha e suba o serviço de novo.", service),
			Snippet: fmt.Sprintf("- %q", mapping),
		}
	}
	return &Fix{
		Summary: "Recrie o container publicando a porta só no localhost.",
		Snippet: "-p " + mapping,
	}
}
