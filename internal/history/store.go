// Package history guarda em disco quando cada porta ficou exposta.
package history

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/GabrielLima2803/fresta/internal/domain"
	"github.com/GabrielLima2803/fresta/internal/jsonfile"
)

// Store é o arquivo do histórico.
type Store struct {
	Path string
}

// DefaultPath respeita XDG_STATE_HOME.
func DefaultPath() (string, error) {
	stateDir := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(stateDir) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		stateDir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(stateDir, "fresta", "history.json"), nil
}

// Load lê o histórico. Arquivo ausente é um histórico vazio.
func (s Store) Load() (domain.History, error) {
	var saved domain.History
	content, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return saved, nil
	}
	if err != nil {
		return saved, err
	}
	if err := json.Unmarshal(content, &saved); err != nil {
		return saved, fmt.Errorf("histórico inválido em %s: %w", s.Path, err)
	}
	return saved, nil
}

// Record compara o relatório com o anterior e só grava se algo mudou.
func (s Store) Record(report domain.Report, now time.Time) (err error) {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlock()) }()

	saved, err := s.Load()
	if err != nil {
		return err
	}
	updated, changed := saved.Record(report, now)
	if !changed {
		return nil
	}
	return jsonfile.Write(s.Path, updated)
}

// lock evita que a extensão e o terminal gravem juntos e um apague o evento do
// outro. O kernel solta a trava se o processo morrer.
func (s Store) lock() (unlock func() error, err error) {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(s.Path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file.Close, nil
}
