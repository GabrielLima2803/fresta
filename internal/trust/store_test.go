package trust

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStoreGuardaERemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresta", "trusted.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"b", "a", "a"} {
		if err := store.Add(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Remove("b"); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Has("a") || reopened.Has("b") || len(reopened.IDs()) != 1 {
		t.Errorf("ids = %v", reopened.IDs())
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("permissão = %v, %v; só o dono deve ler e escrever", info.Mode(), err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("sobrou arquivo temporário: %v", entries)
	}
}

func TestStoreCorrompidaEErro(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trusted.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Error("lista corrompida não pode ser tratada como vazia em silêncio")
	}
}
