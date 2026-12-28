package collector

import (
	"errors"
	"io/fs"
	"os"
	"strings"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

// UFW descobre se o firewall está ativo sem root.
//
// `ufw status` exige root, mas o ufw.conf é legível por todos e o próprio UFW
// grava ENABLED nele ao ser ligado ou desligado. As regras (user.rules) não são
// legíveis, então não dá para saber quais portas foram liberadas.
type UFW struct {
	ConfigPath string
	BinaryPath string
}

func (u UFW) State() (domain.Firewall, error) {
	state, err := u.readState()
	if state == domain.FirewallAbsent {
		return domain.Firewall{Name: domain.FirewallNone, State: state}, err
	}
	return domain.Firewall{Name: domain.UFW, State: state}, err
}

func (u UFW) readState() (domain.FirewallState, error) {
	// `apt remove` deixa o ufw.conf para trás: sem o binário, não há firewall.
	if _, err := os.Stat(u.BinaryPath); errors.Is(err, fs.ErrNotExist) {
		return domain.FirewallAbsent, nil
	}

	content, err := os.ReadFile(u.ConfigPath)
	if err != nil {
		return domain.FirewallUnknown, err
	}

	state := domain.FirewallUnknown
	for line := range strings.Lines(string(content)) {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found || key != "ENABLED" {
			continue
		}
		switch strings.ToLower(strings.Trim(value, `"' `)) {
		case "yes":
			state = domain.FirewallActive
		case "no":
			state = domain.FirewallInactive
		}
	}
	if state == domain.FirewallUnknown {
		return state, errors.New("ENABLED ausente ou inválido em " + u.ConfigPath)
	}
	return state, nil
}
