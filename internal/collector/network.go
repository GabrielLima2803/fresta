package collector

import (
	"net"
	"net/netip"
	"strings"
)

const tailscalePrefix = "tailscale"

// UpInterfaces lista as interfaces de rede ligadas, sem a loopback.
func UpInterfaces() ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			names = append(names, iface.Name)
		}
	}
	return names, nil
}

// TailscaleAddresses lista os endereços desta máquina na Tailscale. Usa o nome da
// interface porque a faixa 100.64.0.0/10 também é usada por provedores.
func TailscaleAddresses() ([]netip.Addr, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var found []netip.Addr
	for _, iface := range interfaces {
		if !strings.HasPrefix(iface.Name, tailscalePrefix) {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			if prefix, err := netip.ParsePrefix(address.String()); err == nil {
				found = append(found, prefix.Addr())
			}
		}
	}
	return found, nil
}
