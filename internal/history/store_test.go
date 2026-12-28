package history

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

func exposed(id string) domain.Report {
	return domain.Report{Findings: []domain.Finding{{ID: id, Verdict: domain.VerdictOpen}}}
}

func TestGravaSoParaODonoESoQuandoMuda(t *testing.T) {
	store := Store{Path: filepath.Join(t.TempDir(), "fresta", "history.json")}
	if err := store.Record(exposed("a"), time.Now()); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(store.Path)
	if err != nil || before.Mode().Perm() != 0o600 {
		t.Fatalf("arquivo = %v, %v", before, err)
	}
	if err := store.Record(exposed("a"), time.Now()); err != nil {
		t.Fatal(err)
	}
	if after, err := os.Stat(store.Path); err != nil || !os.SameFile(before, after) {
		t.Errorf("sem mudança, o arquivo não deveria ser regravado: %v", err)
	}
}

func TestGravacoesSimultaneasNaoSePerdem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	var group sync.WaitGroup
	for _, id := range []string{"a", "b", "c", "d", "e", "f"} {
		group.Go(func() {
			if err := (Store{Path: path}).Record(exposed(id), time.Now()); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	saved, err := Store{Path: path}.Load()
	// 1 presente e, em cada uma das 5 trocas, 1 fechada e 1 aberta.
	if err != nil || len(saved.Events) != 11 {
		t.Errorf("eventos = %d, err = %v", len(saved.Events), err)
	}
}

func TestArquivoInvalidoEErroENaoEApagado(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (Store{Path: path}).Record(exposed("a"), time.Now()); err == nil {
		t.Error("um histórico corrompido não pode ser trocado em silêncio")
	}
	if content, _ := os.ReadFile(path); string(content) != "{" {
		t.Errorf("conteúdo = %q", content)
	}
}
