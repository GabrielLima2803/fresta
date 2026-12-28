// Comando fresta: mostra quais portas desta máquina o firewall não está protegendo.
package main

import (
	"os"

	"github.com/GabrielLima2803/fresta/internal/cli"
)

// version é preenchida no build (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	os.Exit(cli.Execute(os.Args[1:], version, os.Stdout, os.Stderr))
}
