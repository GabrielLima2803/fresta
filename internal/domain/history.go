package domain

import (
	"cmp"
	"slices"
	"time"
)

type EventKind string

const (
	// EventPresent: já estava exposta quando o registro começou.
	EventPresent EventKind = "present"
	EventOpened  EventKind = "opened"
	EventClosed  EventKind = "closed"
)

// Exposure é o que o histórico guarda de uma porta exposta.
type Exposure struct {
	ID       string   `json:"id"`
	Protocol Protocol `json:"protocol"`
	Port     uint16   `json:"port"`
	Service  string   `json:"service"`
	Risk     Risk     `json:"risk"`
	Verdict  Verdict  `json:"verdict"`
	// Owner é o container ou processo, vazio se não identificado.
	Owner string `json:"owner,omitempty"`
}

// Event é uma porta que passou a ficar, ou deixou de ficar, exposta. Time é a
// hora da verificação que percebeu, não a da mudança.
type Event struct {
	Time     time.Time `json:"time"`
	Kind     EventKind `json:"kind"`
	Exposure Exposure  `json:"exposure"`
}

// maxEvents limita o arquivo: uma porta que abre e fecha sem parar não pode
// encher o disco.
const maxEvents = 1000

// History compara cada verificação com a anterior.
type History struct {
	Started bool `json:"started"`
	// Incomplete é o que faltou na última verificação; veja Record.
	Incomplete []string   `json:"incomplete"`
	Exposed    []Exposure `json:"exposed"`
	Events     []Event    `json:"events"`
}

// Record devolve o histórico atualizado e se algo mudou.
//
// Quando o que dá para enxergar muda (o Docker parou de responder, por exemplo),
// a comparação espera a verificação seguinte. Sem isso, uma falha passageira
// viraria "a porta fechou".
func (h History) Record(report Report, now time.Time) (History, bool) {
	if h.Started && !slices.Equal(h.Incomplete, report.Incomplete) {
		h.Incomplete = report.Incomplete
		return h, true
	}

	current := exposuresOf(report)
	appeared := EventOpened
	if !h.Started {
		appeared = EventPresent
	}
	events := append(newEvents(EventClosed, missingFrom(current, h.Exposed), now),
		newEvents(appeared, missingFrom(h.Exposed, current), now)...)
	if h.Started && len(events) == 0 {
		return h, false
	}

	all := slices.Concat(h.Events, events)
	return History{
		Started:    true,
		Incomplete: report.Incomplete,
		Exposed:    current,
		Events:     all[max(0, len(all)-maxEvents):],
	}, true
}

// Latest devolve os eventos mais recentes, do mais novo para o mais antigo.
func (h History) Latest(limit int) []Event {
	latest := slices.Clone(h.Events[max(0, len(h.Events)-limit):])
	slices.Reverse(latest)
	return latest
}

func exposuresOf(report Report) []Exposure {
	exposures := []Exposure{}
	for _, finding := range report.Findings {
		if !finding.IsExposed() {
			continue
		}
		exposures = append(exposures, Exposure{
			ID:       finding.ID,
			Protocol: finding.Endpoint.Protocol,
			Port:     finding.Endpoint.Port,
			Service:  finding.Service.Name,
			Risk:     finding.Service.Risk,
			Verdict:  finding.Verdict,
			Owner:    ownerName(finding.Endpoint),
		})
	}
	return exposures
}

func ownerName(endpoint Endpoint) string {
	if endpoint.Container != nil {
		return cmp.Or(endpoint.Container.Name, "container")
	}
	if endpoint.Process != nil {
		return endpoint.Process.Name
	}
	return ""
}

// missingFrom devolve o que está em candidates e não em known.
func missingFrom(known, candidates []Exposure) []Exposure {
	return slices.DeleteFunc(slices.Clone(candidates), func(candidate Exposure) bool {
		return slices.ContainsFunc(known, func(e Exposure) bool { return e.ID == candidate.ID })
	})
}

func newEvents(kind EventKind, exposures []Exposure, now time.Time) []Event {
	events := make([]Event, 0, len(exposures))
	for _, exposure := range exposures {
		events = append(events, Event{Time: now, Kind: kind, Exposure: exposure})
	}
	return events
}
