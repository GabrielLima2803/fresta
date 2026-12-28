package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/GabrielLima2803/fresta/internal/collector"
	"github.com/GabrielLima2803/fresta/internal/domain"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

const absent, inactive, active = "absent", "inactive", "active"

// scannerWith simula uma máquina com cada firewall no estado dado.
func scannerWith(t *testing.T, ufw, firewalld string) Scanner {
	t.Helper()
	root := t.TempDir()
	path := func(name string) string { return filepath.Join(root, name) }
	if ufw != absent {
		write(t, path("ufw"), "")
		write(t, path("ufw.conf"), map[string]string{active: "ENABLED=yes\n", inactive: "ENABLED=no\n"}[ufw])
	}
	if firewalld != absent {
		write(t, path("firewalld"), "")
	}
	write(t, path("proc/1/comm"), "init\n")
	if firewalld == active {
		write(t, path("proc/2/comm"), "firewalld\n")
		write(t, path("proc/2/status"), "Uid:\t0\t0\t0\t0\n")
	}
	return Scanner{
		UFW: collector.UFW{BinaryPath: path("ufw"), ConfigPath: path("ufw.conf")},
		Firewalld: collector.Firewalld{
			BinaryPath: path("firewalld"), Proc: collector.Proc{Root: path("proc")},
			Query: func(context.Context, ...string) ([]byte, error) { return nil, errors.New("sem D-Bus") },
		},
	}
}

func TestEscolheOFirewall(t *testing.T) {
	tests := map[string]struct {
		ufw, firewalld string
		wantName       domain.FirewallName
		wantState      domain.FirewallState
	}{
		"nenhum":                            {absent, absent, domain.FirewallNone, domain.FirewallAbsent},
		"só o firewalld ativo":              {absent, active, domain.Firewalld, domain.FirewallActive},
		"só o firewalld, parado":            {absent, inactive, domain.Firewalld, domain.FirewallInactive},
		"UFW ativo e firewalld parado":      {active, inactive, domain.UFW, domain.FirewallActive},
		"UFW desligado e firewalld ativo":   {inactive, active, domain.Firewalld, domain.FirewallActive},
		"os dois ativos: vale o que se lê":  {active, active, domain.Firewalld, domain.FirewallActive},
		"UFW desligado e firewalld ausente": {inactive, absent, domain.UFW, domain.FirewallInactive},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			scanner := scannerWith(t, tt.ufw, tt.firewalld)
			got, _ := scanner.firewall(context.Background())
			if got.Name != tt.wantName || got.State != tt.wantState {
				t.Errorf("firewall = %s %s", got.Name, got.State)
			}
		})
	}
}
