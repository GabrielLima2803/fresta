package collector

import (
	"fmt"
	"strings"
	"unicode"
)

// safeText torna visíveis os caracteres de controle e bidirecionais.
//
// Nome de processo e label de container são escolhidos por terceiros: sem isso,
// uma sequência ANSI poderia apagar um alerta do terminal.
func safeText(value string) string {
	var out strings.Builder
	for _, char := range value {
		if unicode.IsControl(char) || unicode.Is(unicode.Bidi_Control, char) {
			fmt.Fprintf(&out, `\u%04x`, char)
			continue
		}
		out.WriteRune(char)
	}
	return out.String()
}
