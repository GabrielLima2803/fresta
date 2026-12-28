// Package scan orquestra os coletores e aplica as regras do domínio.
package scan

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/GabrielLima2803/fresta/internal/collector"
	"github.com/GabrielLima2803/fresta/internal/domain"
)

type Scanner struct {
	Proc      collector.Proc
	UFW       collector.UFW
	Firewalld collector.Firewalld
	Docker    collector.Docker
	// VPNAddresses lista os endereços desta máquina na Tailscale.
	VPNAddresses func() ([]netip.Addr, error)
}

// ForHost monta um Scanner com os caminhos reais do sistema.
func ForHost() Scanner {
	proc := collector.Proc{Root: "/proc"}
	return Scanner{
		Proc: proc,
		UFW:  collector.UFW{ConfigPath: "/etc/ufw/ufw.conf", BinaryPath: "/usr/sbin/ufw"},
		Firewalld: collector.Firewalld{
			BinaryPath: "/usr/sbin/firewalld", Proc: proc,
			Interfaces: collector.UpInterfaces, Query: collector.QueryBus,
		},
		Docker:       collector.Docker{SocketPath: "/var/run/docker.sock", Proc: proc},
		VPNAddresses: collector.TailscaleAddresses,
	}
}

// Run só falha se não der para listar as portas da máquina. Problemas no
// firewall ou no Docker viram itens de Incomplete.
func (s Scanner) Run(ctx context.Context, isTrusted func(id string) bool) (domain.Report, error) {
	sockets, err := s.Proc.ListeningSockets()
	if err != nil {
		return domain.Report{}, fmt.Errorf("falha ao listar as portas em escuta: %w", err)
	}

	published, incomplete, err := s.Docker.PublishedPorts(ctx)
	if err != nil {
		incomplete = append(incomplete, fmt.Sprintf("falha ao analisar o Docker: %v", err))
	}

	firewall, err := s.firewall(ctx)
	if err != nil {
		incomplete = append(incomplete, fmt.Sprintf("falha ao ler o firewall: %v", err))
	}

	// Sem os endereços da VPN, as portas dela só recebem o veredito comum.
	vpnAddresses, err := s.VPNAddresses()
	if err != nil {
		incomplete = append(incomplete, fmt.Sprintf("falha ao listar as interfaces de rede: %v", err))
	}

	host := domain.Host{Firewall: firewall, VPNAddresses: vpnAddresses}
	return domain.Report{
		Firewall:   firewall,
		Findings:   domain.Assess(domain.MergeEndpoints(sockets, published), host, isTrusted),
		Incomplete: incomplete,
	}, nil
}

// firewall escolhe qual relatar: o que estiver ativo e, sem nenhum ativo, o que
// estiver instalado. Com os dois ativos, vale o firewalld, que mostra as regras.
func (s Scanner) firewall(ctx context.Context) (domain.Firewall, error) {
	firewalld, firewalldErr := s.Firewalld.State(ctx)
	if firewalld.State == domain.FirewallActive {
		return firewalld, firewalldErr
	}
	ufw, ufwErr := s.UFW.State()
	if ufw.State == domain.FirewallAbsent {
		return firewalld, firewalldErr
	}
	return ufw, errors.Join(firewalldErr, ufwErr)
}
