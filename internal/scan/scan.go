// Package scan orquestra os coletores e aplica as regras do domínio.
package scan

import (
	"context"
	"fmt"

	"github.com/GabrielLima2803/fresta/internal/collector"
	"github.com/GabrielLima2803/fresta/internal/domain"
)

type Scanner struct {
	Proc   collector.Proc
	UFW    collector.UFW
	Docker collector.Docker
}

// ForHost monta um Scanner com os caminhos reais do sistema.
func ForHost() Scanner {
	proc := collector.Proc{Root: "/proc"}
	return Scanner{
		Proc:   proc,
		UFW:    collector.UFW{ConfigPath: "/etc/ufw/ufw.conf", BinaryPath: "/usr/sbin/ufw"},
		Docker: collector.Docker{SocketPath: "/var/run/docker.sock", Proc: proc},
	}
}

// Run só falha se não der para listar as portas da máquina. Problemas no UFW ou
// no Docker viram itens de Incomplete.
func (s Scanner) Run(ctx context.Context, isTrusted func(id string) bool) (domain.Report, error) {
	sockets, err := s.Proc.ListeningSockets()
	if err != nil {
		return domain.Report{}, fmt.Errorf("falha ao listar as portas em escuta: %w", err)
	}

	published, incomplete, err := s.Docker.PublishedPorts(ctx)
	if err != nil {
		incomplete = append(incomplete, fmt.Sprintf("falha ao analisar o Docker: %v", err))
	}

	firewall, err := s.UFW.State()
	if err != nil {
		incomplete = append(incomplete, fmt.Sprintf("falha ao ler o estado do UFW: %v", err))
	}

	return domain.Report{
		Firewall:   firewall,
		Findings:   domain.Assess(domain.MergeEndpoints(sockets, published), firewall, isTrusted),
		Incomplete: incomplete,
	}, nil
}
