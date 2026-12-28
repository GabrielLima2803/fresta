package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GabrielLima2803/fresta/internal/collector"
	"github.com/GabrielLima2803/fresta/internal/history"
	"github.com/GabrielLima2803/fresta/internal/scan"
	"github.com/GabrielLima2803/fresta/internal/trust"
)

const header = "  sl  local_address rem_address   st\n"

// newApp simula uma máquina sem firewall e sem Docker, com 0.0.0.0:6379 aberta.
func newApp(t *testing.T) (a app, stdout, stderr *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	line := "   0: 00000000:18EB 00000000:0000 0A 0:0 00:0 0 0 0 99 1\n"
	if err := os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(header+line), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := trust.Open(filepath.Join(root, "trusted.json"))
	if err != nil {
		t.Fatal(err)
	}
	proc := collector.Proc{Root: root}
	stdout, stderr = &bytes.Buffer{}, &bytes.Buffer{}
	return app{
		stdout: stdout, stderr: stderr, store: store,
		history: history.Store{Path: filepath.Join(root, "state", "history.json")},
		scanner: scan.Scanner{
			Proc: proc, Docker: collector.Docker{Proc: proc},
			UFW:          collector.UFW{BinaryPath: filepath.Join(root, "ufw")},
			Firewalld:    collector.Firewalld{BinaryPath: filepath.Join(root, "firewalld")},
			VPNAddresses: func() ([]netip.Addr, error) { return nil, nil },
		},
	}, stdout, stderr
}

func TestFluxoDeConfianca(t *testing.T) {
	const id = "tcp/6379/all/process:?"
	a, stdout, stderr := newApp(t)
	failOn := []string{"--format", "json", "--fail-on", "critical"}

	if code := a.run("scan", failOn); code != exitFindings {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	var result struct {
		SchemaVersion int
		Status        string
		Findings      []struct{ ID, Service string }
		Incomplete    []string
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != 1 || result.Status != "exposed" || result.Findings[0].ID != id ||
		result.Findings[0].Service != "Redis" || result.Incomplete == nil {
		t.Errorf("JSON = %s", stdout)
	}

	if code := a.run("trust", []string{id}); code != exitOK {
		t.Fatalf("trust: exit = %d, stderr = %s", code, stderr)
	}
	if code := a.run("scan", failOn); code != exitOK {
		t.Errorf("porta confiável não deveria reprovar: exit = %d", code)
	}
	if code := a.run("untrust", []string{id}); code != exitOK {
		t.Errorf("untrust: exit = %d, stderr = %s", code, stderr)
	}
	if code := a.run("scan", failOn); code != exitFindings {
		t.Errorf("a porta precisa voltar a alertar: exit = %d", code)
	}
}

func TestErrosDeUso(t *testing.T) {
	tests := map[string][]string{
		"comando desconhecido":                {"escanear"},
		"formato inválido":                    {"scan", "--format", "xml"},
		"risco inválido":                      {"scan", "--fail-on", "enorme"},
		"history com formato inválido":        {"history", "--format", "xml"},
		"history com limite inválido":         {"history", "--limit", "0"},
		"trust sem id":                        {"trust"},
		"trust de porta que não está exposta": {"trust", "tcp/1/all/process:x"},
		"untrust de id desconhecido":          {"untrust", "x"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			a, _, stderr := newApp(t)
			if code := a.run(args[0], args[1:]); code != exitError || stderr.Len() == 0 {
				t.Errorf("exit = %d, stderr = %q", code, stderr)
			}
		})
	}
}

func TestRelatorioNoTerminal(t *testing.T) {
	a, stdout, _ := newApp(t)
	a.run("scan", nil)
	for _, want := range []string{"nenhum encontrado", "6379/tcp", "Redis", "risco crítico", "exposta na rede em 0.0.0.0"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("faltou %q em:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout.String(), "\x1b") {
		t.Error("cor só quando a saída é um terminal")
	}
}

func TestHistoricoSoGravaQuandoPedido(t *testing.T) {
	a, stdout, stderr := newApp(t)
	a.run("scan", nil)
	stdout.Reset()
	a.run("history", nil)
	if !strings.Contains(stdout.String(), "Nenhum evento") {
		t.Errorf("sem --record, nada deveria ser gravado:\n%s", stdout)
	}

	a.run("scan", []string{"--record"})
	stdout.Reset()
	if code := a.run("history", nil); code != exitOK || !strings.Contains(stdout.String(), "6379/tcp  Redis  já estava exposta") {
		t.Errorf("exit = %d, stderr = %s, histórico:\n%s", code, stderr, stdout)
	}
	stdout.Reset()
	a.run("history", []string{"--format", "json", "--limit", "1"})
	if !strings.Contains(stdout.String(), `"kind": "present"`) {
		t.Errorf("JSON = %s", stdout)
	}
}

func TestFalhaNoHistoricoNaoEscondeORelatorio(t *testing.T) {
	a, stdout, stderr := newApp(t)
	a.history.Path = "/dev/null/history.json"
	code := a.run("scan", []string{"--record"})
	if code != exitOK || !strings.Contains(stdout.String(), "Redis") || !strings.Contains(stderr.String(), "histórico") {
		t.Errorf("exit = %d, stdout = %s, stderr = %s", code, stdout, stderr)
	}
}
