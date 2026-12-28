package collector

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

// Linhas reais de /proc/net/tcp: 127.0.0.1:5433, 0.0.0.0:9999 e uma conexão
// estabelecida, que não é uma porta em escuta.
const procNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1539 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 8455 1 000000002af7d3d1 100 0 0 10 0
   1: 00000000:270F 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11271 2 00000000ccf6614e 100 0 0 10 0
   2: 0100007F:1539 0100007F:C001 01 00000000:00000000 00:00000000 00000000     0        0 8500 1 000000002af7d3d2 100 0 0 10 0
`

const proxyCmdline = "/usr/bin/docker-proxy\x00-proto\x00tcp\x00-host-ip\x000.0.0.0\x00-host-port\x005432\x00-container-ip\x00172.17.0.2\x00-container-port\x005432\x00-use-listen-fd\x00"

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

type processFixture struct{ pid, name, uid, cmdline string }

func fakeProcess(t *testing.T, root string, process processFixture) {
	t.Helper()
	pid, name, uid := process.pid, process.name, process.uid
	writeFile(t, filepath.Join(root, pid, "comm"), name+"\n")
	writeFile(t, filepath.Join(root, pid, "status"), "Name:\t"+name+"\nUid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+"\n")
	writeFile(t, filepath.Join(root, pid, "cmdline"), process.cmdline)
}

func fakeProc(t *testing.T) Proc {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "net", "tcp"), procNetTCP)
	return Proc{Root: root}
}

func serveDocker(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	// t.TempDir() pode passar do limite de 108 bytes de um socket Unix.
	directory, err := os.MkdirTemp("", "fresta")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })

	path := filepath.Join(directory, "docker.sock")
	socket, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener = socket
	server.Start()
	t.Cleanup(server.Close)
	return path
}

func TestListeningSockets(t *testing.T) {
	proc := fakeProc(t)
	fakeProcess(t, proc.Root, processFixture{"42", "node", "1000", "node"})
	descriptors := filepath.Join(proc.Root, "42", "fd")
	if err := os.MkdirAll(descriptors, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[11271]", filepath.Join(descriptors, "3")); err != nil {
		t.Fatal(err)
	}

	got, err := proc.ListeningSockets()
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.Socket{
		{Address: netip.MustParseAddr("127.0.0.1"), Port: 5433},
		{Address: netip.MustParseAddr("0.0.0.0"), Port: 9999, Process: domain.Process{PID: 42, Name: "node"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("sockets = %+v, esperado %+v", got, want)
	}
}

func TestListeningSocketsFalhaComFormatoDesconhecido(t *testing.T) {
	proc := Proc{Root: t.TempDir()}
	writeFile(t, filepath.Join(proc.Root, "net", "tcp"), "cabeçalho\nlinha curta\n")
	if _, err := proc.ListeningSockets(); err == nil {
		t.Error("um /proc ilegível não pode virar \"nenhuma porta\"")
	}
}

func TestParseKernelAddress(t *testing.T) {
	tests := map[string]string{
		"0100007F:1538":                         "127.0.0.1:5432",
		"014DA8C0:0050":                         "192.168.77.1:80",
		"00000000000000000000000000000000:1538": "[::]:5432",
		"00000000000000000000000001000000:1538": "[::1]:5432",
		"0000000000000000FFFF00000100007F:1538": "127.0.0.1:5432", // IPv4 mapeado em IPv6
	}
	for input, want := range tests {
		got, err := parseKernelAddress(input)
		if err != nil || got.String() != want {
			t.Errorf("parseKernelAddress(%q) = %v, %v; esperado %s", input, got, err, want)
		}
	}
	for _, invalid := range []string{"", "0100007F", "XX:1538", "01:1538", "0100007F:FFFFF"} {
		if _, err := parseKernelAddress(invalid); err == nil {
			t.Errorf("parseKernelAddress(%q) deveria falhar", invalid)
		}
	}
}

func TestDockerPelaAPI(t *testing.T) {
	proc := fakeProc(t)
	fakeProcess(t, proc.Root, processFixture{"10", "dockerd", "0", "dockerd"})
	containers, err := os.ReadFile("testdata/containers.json")
	if err != nil {
		t.Fatal(err)
	}
	socket := serveDocker(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(containers) })

	ports, notes, err := Docker{SocketPath: socket, Proc: proc}.PublishedPorts(context.Background())
	if err != nil || len(notes) > 0 {
		t.Fatalf("notes = %v, err = %v", notes, err)
	}
	if len(ports) != 2 {
		t.Fatalf("portas = %+v; a porta 9999 não foi publicada e deveria ficar de fora", ports)
	}
	want := domain.Container{
		ID:             "e3012a81348670e7cf0780a5b80b5a0efe36e0102c8b04e2632f2d4addef64d7",
		Name:           "pg",
		Image:          "postgres:lab",
		Port:           5432,
		ComposeService: "db",
	}
	if ports[1].Container != want {
		t.Errorf("container = %+v, esperado %+v", ports[1].Container, want)
	}
}

func TestDockerSemAcessoUsaDockerProxyEAvisa(t *testing.T) {
	failures := map[string]string{
		"socket ausente": filepath.Join(t.TempDir(), "nao-existe.sock"),
		"erro da API": serveDocker(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}),
		"JSON inválido": serveDocker(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{")) }),
	}
	for name, socket := range failures {
		t.Run(name, func(t *testing.T) {
			proc := fakeProc(t)
			fakeProcess(t, proc.Root, processFixture{"10", "dockerd", "0", "dockerd"})
			fakeProcess(t, proc.Root, processFixture{"11", "docker-proxy", "0", proxyCmdline})

			ports, notes, err := Docker{SocketPath: socket, Proc: proc}.PublishedPorts(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(ports) != 1 || ports[0].Port != 5432 || ports[0].Container.Port != 5432 {
				t.Errorf("portas = %+v", ports)
			}
			if len(notes) != 1 {
				t.Errorf("a análise parcial precisa de um aviso, notes = %v", notes)
			}
		})
	}
}

func TestDockerParadoNaoEAcordado(t *testing.T) {
	called := false
	socket := serveDocker(t, func(http.ResponseWriter, *http.Request) { called = true })
	if _, _, err := (Docker{SocketPath: socket, Proc: fakeProc(t)}).PublishedPorts(context.Background()); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Error("conectar no socket com o Docker parado faria o systemd iniciá-lo")
	}
}

func TestDockerProxyDeOutroUsuarioEIgnorado(t *testing.T) {
	proc := fakeProc(t)
	fakeProcess(t, proc.Root, processFixture{"11", dockerProxyName, "1000", proxyCmdline})
	ports, err := proc.proxiedPorts()
	if err != nil || len(ports) > 0 {
		t.Errorf("portas = %+v, err = %v; só o docker-proxy do root conta", ports, err)
	}
}

func TestUFWState(t *testing.T) {
	tests := map[string]struct {
		config  string
		want    domain.FirewallState
		wantErr bool
	}{
		"ativo":              {config: "# comentário\nENABLED=yes\nLOGLEVEL=low\n", want: domain.FirewallActive},
		"desligado":          {config: "ENABLED=no\n", want: domain.FirewallInactive},
		"valor inválido":     {config: "ENABLED=talvez\n", want: domain.FirewallUnknown, wantErr: true},
		"comentado":          {config: "#ENABLED=yes\n", want: domain.FirewallUnknown, wantErr: true},
		"aspas e maiúsculas": {config: "ENABLED=\"YES\"\n", want: domain.FirewallActive},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			ufw := UFW{ConfigPath: filepath.Join(directory, "ufw.conf"), BinaryPath: filepath.Join(directory, "ufw")}
			writeFile(t, ufw.ConfigPath, tt.config)
			writeFile(t, ufw.BinaryPath, "")

			got, err := ufw.State()
			if got.State != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("State() = %v, %v; esperado %v", got, err, tt.want)
			}
		})
	}
}

func TestUFWDesinstaladoComConfigAntiga(t *testing.T) {
	directory := t.TempDir()
	ufw := UFW{ConfigPath: filepath.Join(directory, "ufw.conf"), BinaryPath: filepath.Join(directory, "ufw")}
	writeFile(t, ufw.ConfigPath, "ENABLED=yes\n")
	if got, err := ufw.State(); err != nil || got.State != domain.FirewallAbsent {
		t.Errorf("State() = %v, %v", got, err)
	}
}

func TestSafeTextNeutralizaControles(t *testing.T) {
	got := safeText("node\x1b[2K\r\u202egnp")
	if strings.ContainsAny(got, "\x1b\r\u202e") || got != `node\u001b[2K\u000d\u202egnp` {
		t.Errorf("safeText = %q", got)
	}
}
