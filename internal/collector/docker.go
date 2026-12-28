package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

const (
	dockerDaemonName      = "dockerd"
	dockerComposeService  = "com.docker.compose.service"
	maxDockerResponseSize = 32 << 20
)

// Docker lista as portas publicadas pelo Docker do sistema.
type Docker struct {
	SocketPath string
	Proc       Proc
}

// PublishedPorts devolve as portas e, em notes, o que não deu para analisar.
func (d Docker) PublishedPorts(ctx context.Context) (ports []domain.PublishedPort, notes []string, err error) {
	// Com systemd, conectar no socket LIGA o Docker. Um monitor não pode ter
	// esse efeito colateral, então só fala com ele se já estiver rodando.
	daemons, err := d.Proc.rootPIDs(dockerDaemonName)
	if err != nil {
		return nil, nil, err
	}
	if len(daemons) == 0 {
		return nil, nil, nil
	}

	ports, apiErr := d.queryAPI(ctx)
	if apiErr == nil {
		return ports, nil, nil
	}

	ports, err = d.Proc.proxiedPorts()
	if err != nil {
		return nil, nil, err
	}
	return ports, []string{describeAPIError(apiErr)}, nil
}

func describeAPIError(err error) string {
	const consequence = "as portas vieram do docker-proxy, sem nome de container, e podem faltar algumas"
	if errors.Is(err, fs.ErrPermission) {
		return "sem permissão para consultar o Docker: " + consequence
	}
	return fmt.Sprintf("falha ao consultar o Docker (%v): %s", err, consequence)
}

// apiContainer é o pedaço de GET /containers/json que interessa aqui.
type apiContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	Labels map[string]string `json:"Labels"`
	Ports  []apiPort         `json:"Ports"`
}

type apiPort struct {
	IP          string `json:"IP"`
	PrivatePort uint16 `json:"PrivatePort"`
	PublicPort  uint16 `json:"PublicPort"`
	Type        string `json:"Type"`
}

func (d Docker) queryAPI(ctx context.Context) (ports []domain.PublishedPort, err error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", d.SocketPath)
		},
	}
	defer transport.CloseIdleConnections()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json", http.NoBody)
	if err != nil {
		return nil, err
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, response.Body.Close()) }()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resposta inesperada: %s", response.Status)
	}
	var containers []apiContainer
	if err := json.NewDecoder(io.LimitReader(response.Body, maxDockerResponseSize)).Decode(&containers); err != nil {
		return nil, fmt.Errorf("resposta inválida: %w", err)
	}
	return toPublishedPorts(containers)
}

func toPublishedPorts(containers []apiContainer) ([]domain.PublishedPort, error) {
	var ports []domain.PublishedPort
	for _, container := range containers {
		for _, port := range container.Ports {
			if port.PublicPort == 0 {
				continue // EXPOSE sem -p: não sai do container
			}
			address, err := netip.ParseAddr(port.IP)
			if err != nil {
				return nil, fmt.Errorf("endereço inválido na porta %d: %w", port.PublicPort, err)
			}
			ports = append(ports, domain.PublishedPort{
				Protocol:  domain.Protocol(port.Type),
				Address:   address.Unmap(),
				Port:      port.PublicPort,
				Container: toContainer(container, port.PrivatePort),
			})
		}
	}
	return ports, nil
}

func toContainer(container apiContainer, port uint16) domain.Container {
	name := ""
	if len(container.Names) > 0 {
		name = strings.TrimPrefix(container.Names[0], "/")
	}
	return domain.Container{
		ID:             container.ID,
		Name:           safeText(name),
		Image:          safeText(container.Image),
		Port:           port,
		ComposeService: safeText(container.Labels[dockerComposeService]),
	}
}
