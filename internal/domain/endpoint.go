// Package domain contém os tipos e as regras puras do Fresta: sem disco, sem
// rede e sem saber que existem CLI ou GNOME.
package domain

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
)

type Protocol string

const (
	TCP Protocol = "tcp"
	UDP Protocol = "udp"
)

// Socket é um socket TCP em modo de escuta, como o kernel o vê.
type Socket struct {
	Address netip.Addr
	Port    uint16
	Process Process
}

// Process fica vazio quando o socket é de outro usuário: sem root, o kernel não
// diz quem é o dono.
type Process struct {
	PID  int
	Name string
}

// PublishedPort é uma porta que o Docker publicou no host.
type PublishedPort struct {
	Protocol  Protocol
	Address   netip.Addr
	Port      uint16
	Container Container
}

// Container fica sem ID, nome e imagem quando a porta foi descoberta pelo
// docker-proxy, sem acesso à API do Docker.
type Container struct {
	ID             string
	Name           string
	Image          string
	Port           uint16
	ComposeService string
}

// Endpoint é uma porta em escuta e quem responde por ela. O mesmo serviço em
// IPv4 e IPv6 é um Endpoint só, com dois endereços.
type Endpoint struct {
	Protocol  Protocol
	Port      uint16
	Addresses []netip.Addr
	Container *Container
	Process   *Process
}

type scope string

const (
	scopeLocal     scope = "local"
	scopeInterface scope = "interface"
	scopeAll       scope = "all"
)

func scopeOf(address netip.Addr) scope {
	switch {
	case address.IsLoopback():
		return scopeLocal
	case address.IsUnspecified():
		return scopeAll
	default:
		return scopeInterface
	}
}

// IsLocal diz se a porta só atende a própria máquina.
func (e Endpoint) IsLocal() bool {
	return !slices.ContainsFunc(e.Addresses, func(address netip.Addr) bool {
		return !address.IsLoopback()
	})
}

// ID identifica o endpoint entre execuções e é a chave da lista de confiança.
//
// Inclui o alcance e a imagem de propósito: confiar no "pg" preso a uma
// interface de VPN não vale para ele aberto em 0.0.0.0, nem para outra imagem
// que reaproveite o mesmo nome.
func (e Endpoint) ID() string {
	return fmt.Sprintf("%s/%d/%s/%s", e.Protocol, e.Port, scopeOf(e.Addresses[0]), e.owner())
}

func (e Endpoint) owner() string {
	if e.Container != nil {
		return fmt.Sprintf("container:%s@%s", orUnknown(e.Container.Name), orUnknown(e.Container.Image))
	}
	if e.Process != nil {
		return "process:" + orUnknown(e.Process.Name)
	}
	return "process:?"
}

func orUnknown(value string) string {
	return cmp.Or(value, "?")
}

// MergeEndpoints junta o que o kernel vê com o que o Docker publicou.
//
// Cada porta publicada também aparece como um socket do docker-proxy. O socket
// é descartado para a porta não ser contada duas vezes.
func MergeEndpoints(sockets []Socket, published []PublishedPort) []Endpoint {
	merger := endpointMerger{byID: map[string]*Endpoint{}}
	proxied := map[netip.AddrPort]bool{}

	for _, port := range published {
		if port.Protocol == TCP {
			proxied[netip.AddrPortFrom(port.Address, port.Port)] = true
		}
		merger.add(Endpoint{
			Protocol:  port.Protocol,
			Port:      port.Port,
			Addresses: []netip.Addr{port.Address},
			Container: &port.Container,
		})
	}

	for _, socket := range sockets {
		if proxied[netip.AddrPortFrom(socket.Address, socket.Port)] {
			continue
		}
		merger.add(Endpoint{
			Protocol:  TCP,
			Port:      socket.Port,
			Addresses: []netip.Addr{socket.Address},
			Process:   &socket.Process,
		})
	}

	return merger.sorted()
}

type endpointMerger struct {
	byID map[string]*Endpoint
}

func (m endpointMerger) add(endpoint Endpoint) {
	id := endpoint.ID()
	existing, ok := m.byID[id]
	if !ok {
		m.byID[id] = &endpoint
		return
	}
	if !slices.Contains(existing.Addresses, endpoint.Addresses[0]) {
		existing.Addresses = append(existing.Addresses, endpoint.Addresses[0])
	}
}

// sorted devolve uma ordem estável: a extensão só redesenha o menu quando a
// saída muda.
func (m endpointMerger) sorted() []Endpoint {
	endpoints := make([]Endpoint, 0, len(m.byID))
	for _, endpoint := range m.byID {
		slices.SortFunc(endpoint.Addresses, netip.Addr.Compare)
		endpoints = append(endpoints, *endpoint)
	}
	slices.SortFunc(endpoints, func(a, b Endpoint) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.ID(), b.ID()))
	})
	return endpoints
}
