package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

type jsonHistory struct {
	SchemaVersion int            `json:"schemaVersion"`
	Events        []domain.Event `json:"events"`
}

var eventTexts = map[domain.EventKind]string{
	domain.EventPresent: "já estava exposta",
	domain.EventOpened:  "ficou exposta",
	domain.EventClosed:  "deixou de ficar exposta",
}

func WriteHistoryJSON(out io.Writer, events []domain.Event) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(jsonHistory{
		SchemaVersion: schemaVersion,
		Events:        append([]domain.Event{}, events...), // [] em vez de null
	})
}

func WriteHistoryTerminal(out io.Writer, events []domain.Event) error {
	if len(events) == 0 {
		_, err := fmt.Fprintln(out, "Nenhum evento registrado. A extensão registra sozinha; no terminal, use: fresta scan --record")
		return err
	}
	var text strings.Builder
	for _, event := range events {
		exposure := event.Exposure
		fmt.Fprintf(&text, "%s  %d/%s  %s  %s", event.Time.Local().Format("2006-01-02 15:04:05"),
			exposure.Port, exposure.Protocol, exposure.Service, eventTexts[event.Kind])
		if exposure.Owner != "" && exposure.Owner != exposure.Service {
			fmt.Fprintf(&text, "  (%s)", exposure.Owner)
		}
		text.WriteString("\n")
	}
	_, err := io.WriteString(out, text.String())
	return err
}
