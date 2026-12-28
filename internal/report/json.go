// Package report apresenta um domain.Report como JSON ou texto.
package report

import (
	"encoding/json"
	"io"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

// schemaVersion muda quando um campo é removido ou muda de sentido. A extensão
// recusa versões que não conhece.
const schemaVersion = 1

type jsonReport struct {
	SchemaVersion int           `json:"schemaVersion"`
	Status        domain.Status `json:"status"`
	Firewall      jsonFirewall  `json:"firewall"`
	Findings      []jsonFinding `json:"findings"`
	Incomplete    []string      `json:"incomplete"`
}

type jsonFirewall struct {
	Name    domain.FirewallName  `json:"name"`
	State   domain.FirewallState `json:"state"`
	Notices []string             `json:"notices"`
}

type jsonFinding struct {
	ID        string          `json:"id"`
	Protocol  domain.Protocol `json:"protocol"`
	Port      uint16          `json:"port"`
	Addresses []string        `json:"addresses"`
	Service   string          `json:"service"`
	Risk      domain.Risk     `json:"risk"`
	Verdict   domain.Verdict  `json:"verdict"`
	Zones     []string        `json:"zones,omitempty"`
	Exposed   bool            `json:"exposed"`
	Trusted   bool            `json:"trusted"`
	Container *jsonContainer  `json:"container,omitempty"`
	Process   *jsonProcess    `json:"process,omitempty"`
	Fix       *jsonFix        `json:"fix,omitempty"`
}

type jsonContainer struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
	Image string `json:"image,omitempty"`
	Port  uint16 `json:"port"`
}

type jsonProcess struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

type jsonFix struct {
	Summary string `json:"summary"`
	Snippet string `json:"snippet,omitempty"`
}

func WriteJSON(out io.Writer, result domain.Report) error {
	findings := make([]jsonFinding, 0, len(result.Findings))
	for _, finding := range result.Findings {
		findings = append(findings, toJSONFinding(finding))
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(jsonReport{
		SchemaVersion: schemaVersion,
		Status:        result.Status(),
		Firewall: jsonFirewall{
			Name: result.Firewall.Name, State: result.Firewall.State, Notices: result.Firewall.Notices(),
		},
		Findings:   findings,
		Incomplete: append([]string{}, result.Incomplete...), // [] em vez de null
	})
}

func toJSONFinding(finding domain.Finding) jsonFinding {
	endpoint := finding.Endpoint
	converted := jsonFinding{
		ID:        finding.ID,
		Protocol:  endpoint.Protocol,
		Port:      endpoint.Port,
		Addresses: addressTexts(endpoint),
		Service:   finding.Service.Name,
		Risk:      finding.Service.Risk,
		Verdict:   finding.Verdict,
		Zones:     zoneNames(finding),
		Exposed:   finding.IsExposed(),
		Trusted:   finding.Trusted,
	}
	if container := endpoint.Container; container != nil {
		converted.Container = &jsonContainer{
			ID: container.ID, Name: container.Name, Image: container.Image, Port: container.Port,
		}
	}
	if process := endpoint.Process; process != nil && process.Name != "" {
		converted.Process = &jsonProcess{PID: process.PID, Name: process.Name}
	}
	if finding.Fix != nil {
		converted.Fix = &jsonFix{Summary: finding.Fix.Summary, Snippet: finding.Fix.Snippet}
	}
	return converted
}

func zoneNames(finding domain.Finding) []string {
	names := make([]string, 0, len(finding.Zones))
	for _, zone := range finding.Zones {
		names = append(names, zone.Name)
	}
	return names
}

func addressTexts(endpoint domain.Endpoint) []string {
	texts := make([]string, 0, len(endpoint.Addresses))
	for _, address := range endpoint.Addresses {
		texts = append(texts, address.String())
	}
	return texts
}
