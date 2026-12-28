// Package collector lê o estado da máquina (/proc, UFW e Docker) e o traduz
// para os tipos do domínio. Nada aqui precisa de root nem executa processos.
package collector

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

const (
	tcpStateListen = "0A"
	// Colunas de /proc/net/tcp; veja proc_pid_net(5).
	columnLocalAddress = 1
	columnState        = 3
	columnInode        = 9
)

// Proc lê um sistema de arquivos no formato do /proc.
type Proc struct {
	Root string
}

// ListeningSockets lista os sockets TCP em escuta, em IPv4 e IPv6.
func (p Proc) ListeningSockets() ([]domain.Socket, error) {
	var listeners []listener
	for _, table := range []string{"tcp", "tcp6"} {
		found, err := readListeners(filepath.Join(p.Root, "net", table))
		// Sem IPv6 no kernel, o tcp6 não existe.
		if table == "tcp6" && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, found...)
	}

	owners, err := p.socketOwners()
	if err != nil {
		return nil, err
	}

	sockets := make([]domain.Socket, 0, len(listeners))
	for _, l := range listeners {
		sockets = append(sockets, domain.Socket{
			Address: l.address.Addr(),
			Port:    l.address.Port(),
			Process: owners[l.inode],
		})
	}
	return sockets, nil
}

type listener struct {
	address netip.AddrPort
	inode   string
}

func readListeners(path string) (listeners []listener, err error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	scanner := bufio.NewScanner(file)
	scanner.Scan() // cabeçalho
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) <= columnInode {
			return nil, fmt.Errorf("linha inesperada em %s: %q", path, scanner.Text())
		}
		if fields[columnState] != tcpStateListen {
			continue
		}
		address, err := parseKernelAddress(fields[columnLocalAddress])
		if err != nil {
			return nil, fmt.Errorf("endereço inválido em %s: %w", path, err)
		}
		listeners = append(listeners, listener{address: address, inode: fields[columnInode]})
	}
	return listeners, scanner.Err()
}

// parseKernelAddress lê "0100007F:1538". O kernel imprime o endereço em palavras
// de 32 bits na ordem de bytes da CPU, e a porta em ordem normal.
func parseKernelAddress(value string) (netip.AddrPort, error) {
	hexAddress, hexPort, found := strings.Cut(value, ":")
	if !found {
		return netip.AddrPort{}, fmt.Errorf("sem porta: %q", value)
	}
	raw, err := hex.DecodeString(hexAddress)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if len(raw) != 4 && len(raw) != 16 {
		return netip.AddrPort{}, fmt.Errorf("tamanho inesperado: %q", value)
	}
	for word := 0; word < len(raw); word += 4 {
		binary.NativeEndian.PutUint32(raw[word:], binary.BigEndian.Uint32(raw[word:]))
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	address, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(address.Unmap(), uint16(port)), nil
}

// socketOwners mapeia inode de socket → processo. Processos de outros usuários
// ficam de fora, porque o kernel não deixa ler os descritores deles.
func (p Proc) socketOwners() (map[string]domain.Process, error) {
	pids, err := p.pids()
	if err != nil {
		return nil, err
	}
	owners := map[string]domain.Process{}
	for _, pid := range pids {
		descriptors := filepath.Join(p.Root, strconv.Itoa(pid), "fd")
		entries, err := os.ReadDir(descriptors)
		if err != nil {
			continue // de outro usuário, ou terminou durante a leitura
		}
		for _, entry := range entries {
			target, err := os.Readlink(filepath.Join(descriptors, entry.Name()))
			if err != nil {
				continue // descritor fechado durante a leitura
			}
			if inode, ok := socketInode(target); ok {
				owners[inode] = domain.Process{PID: pid, Name: p.processName(pid)}
			}
		}
	}
	return owners, nil
}

func socketInode(target string) (string, bool) {
	inode, ok := strings.CutPrefix(target, "socket:[")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(inode, "]")
}

func (p Proc) pids() ([]int, error) {
	entries, err := os.ReadDir(p.Root)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, entry := range entries {
		if pid, err := strconv.Atoi(entry.Name()); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// processName devolve vazio se o processo já terminou.
func (p Proc) processName(pid int) string {
	content, err := os.ReadFile(filepath.Join(p.Root, strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	return safeText(strings.TrimSuffix(string(content), "\n"))
}

// rootPIDs lista os processos do root com este nome.
//
// Exigir root evita dois enganos: o Docker rootless, que não passa por cima do
// UFW, e um processo qualquer que se chame "docker-proxy".
func (p Proc) rootPIDs(name string) ([]int, error) {
	pids, err := p.pids()
	if err != nil {
		return nil, err
	}
	var matches []int
	for _, pid := range pids {
		if p.processName(pid) == name && p.isRootOwned(pid) {
			matches = append(matches, pid)
		}
	}
	return matches, nil
}

func (p Proc) isRootOwned(pid int) bool {
	content, err := os.ReadFile(filepath.Join(p.Root, strconv.Itoa(pid), "status"))
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(content)) {
		if value, ok := strings.CutPrefix(line, "Uid:"); ok {
			ids := strings.Fields(value)
			return len(ids) > 0 && ids[0] == "0"
		}
	}
	return false
}
