package domain

import (
	"fmt"
	"regexp"
	"strings"
)

// Fix é a correção sugerida. Snippet é o trecho pronto para copiar e só contém
// texto fixo, números e nomes de zona validados: nomes de container nunca viram
// comando.
type Fix struct {
	Summary string
	Snippet string
}

func recommendFix(finding Finding, firewall Firewall) *Fix {
	switch finding.Verdict {
	case VerdictLocal, VerdictFiltered, VerdictBlocked:
		return nil
	case VerdictVPN:
		return &Fix{
			Summary: "O serviço escuta só no endereço da Tailscale. Se você reconhece o serviço, marque como confiável; senão, confira o que está publicado.",
			Snippet: "tailscale serve status",
		}
	}
	if finding.Endpoint.Container != nil {
		return containerFix(finding.Endpoint)
	}
	switch finding.Verdict {
	case VerdictAllowed:
		return blockFix(finding)
	case VerdictUnknown:
		return checkFix(firewall.Name)
	default:
		return enableFix(firewall)
	}
}

// Os mesmos caracteres que o firewalld aceita em nomes de zona.
var safeZoneName = regexp.MustCompile(`^[\pL\pN_][\pL\pN_/-]*$`)

// blockFix recusa só esta porta. Remover a liberação não serviria: ela pode vir
// de uma faixa ou de um serviço usado por outras portas.
func blockFix(finding Finding) *Fix {
	const summary = "Configure o serviço para escutar em 127.0.0.1 ou bloqueie a porta no firewalld."
	var commands []string
	for _, zone := range finding.Zones {
		if anyContains(zone.Forwarded, finding.Endpoint.Protocol, finding.Endpoint.Port) {
			return &Fix{
				Summary: "Um redirecionamento (forward-port) do firewalld leva a esta porta. Remova-o ou configure o serviço para escutar em 127.0.0.1.",
			}
		}
		if zone.IsPolicy || !safeZoneName.MatchString(zone.Name) {
			return &Fix{Summary: summary}
		}
		block := fmt.Sprintf(`firewall-cmd --zone=%s --add-rich-rule='%s'`,
			zone.Name, BlockRule(finding.Endpoint.Protocol, finding.Endpoint.Port))
		commands = append(commands, "sudo "+block, "sudo "+block+" --permanent")
	}
	return &Fix{Summary: summary, Snippet: strings.Join(commands, "\n")}
}

// BlockRule é a regra que o Fresta sugere, no formato em que o firewalld a
// devolve. O coletor precisa reconhecê-la, ou o alerta continuaria após a correção.
func BlockRule(protocol Protocol, port uint16) string {
	return fmt.Sprintf(`rule port port="%d" protocol="%s" reject`, port, protocol)
}

func checkFix(firewall FirewallName) *Fix {
	if firewall == Firewalld {
		return &Fix{
			Summary: "Não deu para saber se o firewalld libera esta porta. Confira as regras.",
			Snippet: "firewall-cmd --list-all",
		}
	}
	return &Fix{
		Summary: "Não deu para ler o estado do UFW. Confira se ele está ativo.",
		Snippet: "sudo ufw status verbose",
	}
}

func enableFix(firewall Firewall) *Fix {
	switch firewall.Name {
	case UFW:
		return &Fix{
			Summary: "Configure o serviço para escutar em 127.0.0.1 ou ative o UFW, que por padrão bloqueia conexões de entrada.",
			Snippet: "sudo ufw enable",
		}
	case Firewalld:
		return &Fix{
			Summary: "Configure o serviço para escutar em 127.0.0.1 ou ative o firewalld.",
			Snippet: "sudo systemctl enable --now firewalld",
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
