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

	"github.com/GabrielLima2803/fresta/internal/jsonfile"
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

func (s *Store) save(ids []string) error {
	slices.Sort(ids)
	if err := jsonfile.Write(s.path, document{Trusted: ids}); err != nil {
		return err
	}
	s.ids = ids
	return nil
}
