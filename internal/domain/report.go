package domain

import "slices"

// Status resume o relatório em um estado só, usado pelo ícone da barra.
type Status string

const (
	StatusSafe    Status = "safe"
	StatusTrusted Status = "trusted"
	StatusUnknown Status = "unknown"
	StatusExposed Status = "exposed"
)

type Report struct {
	Firewall FirewallState
	Findings []Finding
	// Incomplete lista tudo que ficou de fora da análise. Se houver algo aqui, a
	// ausência de achados não significa que está tudo bem.
	Incomplete []string
}

func (r Report) Status() Status {
	switch {
	case slices.ContainsFunc(r.Findings, Finding.NeedsAttention):
		return StatusExposed
	case len(r.Incomplete) > 0:
		return StatusUnknown
	case slices.ContainsFunc(r.Findings, Finding.IsExposed):
		return StatusTrusted
	default:
		return StatusSafe
	}
}

// Fails decide o exit code do --fail-on. Análise incompleta também reprova.
func (r Report) Fails(threshold Risk) bool {
	return len(r.Incomplete) > 0 || slices.ContainsFunc(r.Findings, func(finding Finding) bool {
		return finding.NeedsAttention() && finding.Service.Risk.AtLeast(threshold)
	})
}
