package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

type color string

const (
	red    color = "31"
	green  color = "32"
	yellow color = "33"
	gray   color = "90"
)

type TerminalOptions struct {
	Color bool
	// All inclui portas locais e protegidas pelo firewall.
	All bool
}

var firewallNames = map[domain.FirewallName]string{
	domain.UFW:       "UFW",
	domain.Firewalld: "firewalld",
}

func describeFirewall(firewall domain.Firewall) string {
	name := firewallNames[firewall.Name]
	switch firewall.State {
	case domain.FirewallActive:
		return name + " ativo"
	case domain.FirewallInactive:
		return name + " instalado, mas desligado"
	case domain.FirewallAbsent:
		return "nenhum encontrado (UFW ou firewalld)"
	default:
		return "estado do " + name + " desconhecido"
	}
}

func describeVerdict(finding domain.Finding, firewall domain.Firewall) string {
	name := firewallNames[firewall.Name]
	switch finding.Verdict {
	case domain.VerdictLocal:
		return "só nesta máquina"
	case domain.VerdictFiltered:
		return "sujeita às regras do " + name
	case domain.VerdictBlocked:
		return "bloqueada pelo " + name
	case domain.VerdictAllowed:
		return fmt.Sprintf("liberada pelo %s (%s)", name, strings.Join(zoneNames(finding), ", "))
	case domain.VerdictBypass:
		return "o Docker passa por cima do " + name
	case domain.VerdictVPN:
		return "acessível pela Tailscale"
	case domain.VerdictOpen:
		return "exposta na rede"
	default:
		return "exposta, sem saber se o firewall protege"
	}
}

var riskTexts = map[domain.Risk]string{
	domain.RiskCritical: "crítico",
	domain.RiskHigh:     "alto",
	domain.RiskMedium:   "médio",
	domain.RiskLow:      "baixo",
}

func WriteTerminal(out io.Writer, result domain.Report, options TerminalOptions) error {
	paint := func(code color, text string) string {
		if !options.Color {
			return text
		}
		return fmt.Sprintf("\x1b[%sm%s\x1b[0m", code, text)
	}

	var text strings.Builder
	fmt.Fprintf(&text, "Firewall: %s\n", describeFirewall(result.Firewall))
	for _, notice := range result.Firewall.Notices() {
		text.WriteString(paint(yellow, notice) + "\n")
	}

	hidden := 0
	for _, finding := range result.Findings {
		if !finding.IsExposed() && !options.All {
			hidden++
			continue
		}
		text.WriteString("\n" + describeFinding(finding, result.Firewall, paint))
	}

	text.WriteString("\n" + paint(summarize(result)) + "\n")
	if hidden > 0 {
		text.WriteString(paint(gray, fmt.Sprintf("%d porta(s) sem exposição direta ocultas (use --all)", hidden)) + "\n")
	}
	for _, note := range result.Incomplete {
		text.WriteString(paint(yellow, "Análise incompleta: "+note) + "\n")
	}

	_, err := io.WriteString(out, text.String())
	return err
}

func describeFinding(finding domain.Finding, firewall domain.Firewall, paint func(color, string) string) string {
	var text strings.Builder
	fmt.Fprintf(&text, "%s %d/%s  %s  risco %s\n",
		paint(findingColor(finding), "●"), finding.Endpoint.Port, finding.Endpoint.Protocol,
		finding.Service.Name, riskTexts[finding.Service.Risk])

	verdict := describeVerdict(finding, firewall)
	if finding.IsExposed() && finding.Trusted {
		verdict += " (confiável)"
	}
	fmt.Fprintf(&text, "  %s em %s\n", verdict, strings.Join(addressTexts(finding.Endpoint), ", "))
	fmt.Fprintf(&text, "  %s\n", describeOwner(finding.Endpoint))

	if finding.NeedsAttention() && finding.Fix != nil {
		fmt.Fprintf(&text, "  Correção: %s\n", finding.Fix.Summary)
		if finding.Fix.Snippet != "" {
			fmt.Fprintf(&text, "    %s\n", strings.ReplaceAll(finding.Fix.Snippet, "\n", "\n    "))
		}
	}
	if finding.IsExposed() {
		text.WriteString(paint(gray, "  id: "+finding.ID) + "\n")
	}
	return text.String()
}

func findingColor(finding domain.Finding) color {
	switch {
	case finding.NeedsAttention():
		return red
	case finding.IsExposed():
		return yellow
	default:
		return green
	}
}

func describeOwner(endpoint domain.Endpoint) string {
	switch {
	case endpoint.Container != nil && endpoint.Container.Name != "":
		return fmt.Sprintf("container %s (%s)", endpoint.Container.Name, endpoint.Container.Image)
	case endpoint.Container != nil:
		return "container não identificado"
	case endpoint.Process != nil && endpoint.Process.Name != "":
		return fmt.Sprintf("processo %s (pid %d)", endpoint.Process.Name, endpoint.Process.PID)
	default:
		return "processo não identificado (provavelmente de outro usuário)"
	}
}

func summarize(result domain.Report) (color, string) {
	switch result.Status() {
	case domain.StatusExposed:
		count := 0
		for _, finding := range result.Findings {
			if finding.NeedsAttention() {
				count++
			}
		}
		return red, fmt.Sprintf("%d porta(s) exposta(s) sem a sua aprovação", count)
	case domain.StatusTrusted:
		return yellow, "Só há portas expostas que você marcou como confiáveis"
	case domain.StatusUnknown:
		return yellow, "Nada encontrado, mas a análise ficou incompleta"
	default:
		return green, "Nenhuma porta exposta"
	}
}
