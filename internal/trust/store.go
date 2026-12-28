// Package trust guarda as portas que a pessoa marcou como confiáveis.
package trust

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// Store é a lista de confiança em memória, ligada a um arquivo JSON.
type Store struct {
	path string
	ids  []string
}

type document struct {
	Trusted []string `json:"trusted"`
}

// DefaultPath respeita XDG_CONFIG_HOME.
func DefaultPath() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(configDir, "fresta", "trusted.json"), nil
}

// Open lê a lista. Arquivo ausente é uma lista vazia; arquivo inválido é erro,
// para a pessoa saber que a lista dela não está valendo.
func Open(path string) (*Store, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &Store{path: path}, nil
	}
	if err != nil {
		return nil, err
	}
	var saved document
	if err := json.Unmarshal(content, &saved); err != nil {
		return nil, fmt.Errorf("lista de confiança inválida em %s: %w", path, err)
	}
	return &Store{path: path, ids: saved.Trusted}, nil
}

func (s *Store) Has(id string) bool {
	return slices.Contains(s.ids, id)
}

func (s *Store) IDs() []string {
	return slices.Clone(s.ids)
}

func (s *Store) Add(id string) error {
	if s.Has(id) {
		return nil
	}
	return s.save(append(s.IDs(), id))
}

func (s *Store) Remove(id string) error {
	return s.save(slices.DeleteFunc(s.IDs(), func(saved string) bool { return saved == id }))
}

// save troca o arquivo de forma atômica: uma queda no meio da escrita não
// corrompe a lista.
func (s *Store) save(ids []string) (err error) {
	slices.Sort(ids)
	content, err := json.MarshalIndent(document{Trusted: ids}, "", "  ")
	if err != nil {
		return err
	}
	directory := filepath.Dir(s.path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, "trusted-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(temporary.Name()))
		}
	}()

	_, writeErr := temporary.Write(append(content, '\n'))
	if err := errors.Join(writeErr, temporary.Close()); err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), s.path); err != nil {
		return err
	}
	s.ids = ids
	return nil
}
