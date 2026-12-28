package collector

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

const dockerProxyName = "docker-proxy"

// proxiedPorts descobre portas publicadas pelos argumentos do docker-proxy, que
// qualquer usuário pode ler.
//
// É o plano B para quem não está no grupo docker. Pedir para entrar nele seria
// pior: esse grupo equivale a root.
func (p Proc) proxiedPorts() ([]domain.PublishedPort, error) {
	pids, err := p.rootPIDs(dockerProxyName)
	if err != nil {
		return nil, err
	}
	var ports []domain.PublishedPort
	for _, pid := range pids {
		content, err := os.ReadFile(filepath.Join(p.Root, strconv.Itoa(pid), "cmdline"))
		if err != nil {
			continue // terminou durante a leitura
		}
		port, err := parseProxyArgs(strings.Split(string(content), "\x00"))
		if err != nil {
			return nil, fmt.Errorf("argumentos inesperados do docker-proxy (pid %d): %w", pid, err)
		}
		ports = append(ports, port)
	}
	return ports, nil
}

func parseProxyArgs(args []string) (domain.PublishedPort, error) {
	values := map[string]string{}
	for i := 0; i+1 < len(args); i++ {
		if name, ok := strings.CutPrefix(args[i], "-"); ok {
			values[strings.TrimPrefix(name, "-")] = args[i+1]
		}
	}

	address, err := netip.ParseAddr(values["host-ip"])
	if err != nil {
		return domain.PublishedPort{}, err
	}
	hostPort, err := parsePort(values["host-port"])
	if err != nil {
		return domain.PublishedPort{}, err
	}
	containerPort, err := parsePort(values["container-port"])
	if err != nil {
		return domain.PublishedPort{}, err
	}
	return domain.PublishedPort{
		Protocol:  domain.Protocol(values["proto"]),
		Address:   address.Unmap(),
		Port:      hostPort,
		Container: domain.Container{Port: containerPort},
	}, nil
}

func parsePort(value string) (uint16, error) {
	port, err := strconv.ParseUint(value, 10, 16)
	return uint16(port), err
}
