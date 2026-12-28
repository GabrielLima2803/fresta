// Package cli interpreta os argumentos e repassa o trabalho. Sem regra de negócio.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/GabrielLima2803/fresta/internal/domain"
	"github.com/GabrielLima2803/fresta/internal/history"
	"github.com/GabrielLima2803/fresta/internal/report"
	"github.com/GabrielLima2803/fresta/internal/scan"
	"github.com/GabrielLima2803/fresta/internal/trust"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	scanTimeout = 5 * time.Second
)

const usage = `fresta: mostra quais portas desta máquina o firewall não está protegendo

Uso:
  fresta scan [--format terminal|json] [--all] [--fail-on low|medium|high|critical] [--record]
  fresta history [--format terminal|json] [--limit 20]
  fresta trust <id>      marca uma porta exposta como confiável
  fresta untrust <id>    volta a alertar sobre a porta
  fresta trusted         lista as portas confiáveis
  fresta version

Códigos de saída: 0 ok, 1 achados ou análise incompleta com --fail-on, 2 erro
`

type app struct {
	stdout  io.Writer
	stderr  io.Writer
	scanner scan.Scanner
	store   *trust.Store
	history history.Store
}

// Execute roda um comando e devolve o código de saída do processo.
func Execute(args []string, version string, stdout, stderr io.Writer) int {
	if len(args) == 0 || slices.Contains([]string{"help", "-h", "--help"}, args[0]) {
		return printTo(stdout, usage)
	}
	if args[0] == "version" {
		return printTo(stdout, "fresta "+version+"\n")
	}

	store, err := openStore()
	if err != nil {
		return fail(stderr, err)
	}
	historyPath, err := history.DefaultPath()
	if err != nil {
		return fail(stderr, err)
	}
	return app{
		stdout: stdout, stderr: stderr, scanner: scan.ForHost(),
		store: store, history: history.Store{Path: historyPath},
	}.run(args[0], args[1:])
}

func openStore() (*trust.Store, error) {
	path, err := trust.DefaultPath()
	if err != nil {
		return nil, err
	}
	return trust.Open(path)
}

func (a app) run(command string, args []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()

	code, err := exitOK, error(nil)
	switch command {
	case "scan":
		code, err = a.scan(ctx, args)
	case "history":
		err = a.listHistory(args)
	case "trust":
		err = a.trust(ctx, args)
	case "untrust":
		err = a.untrust(args)
	case "trusted":
		err = a.listTrusted()
	default:
		err = fmt.Errorf("comando desconhecido %q (veja: fresta help)", command)
	}
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err != nil {
		return fail(a.stderr, err)
	}
	return code
}

func (a app) scan(ctx context.Context, args []string) (int, error) {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(a.stderr)
	format := flags.String("format", "terminal", "formato da saída: terminal ou json")
	all := flags.Bool("all", false, "inclui portas locais e protegidas pelo firewall")
	record := flags.Bool("record", false, "guarda no histórico o que mudou desde a última verificação")
	failOn := flags.String("fail-on", "", "sai com código 1 a partir deste risco")
	if err := flags.Parse(args); err != nil {
		return exitError, err
	}

	threshold := domain.Risk("")
	if *failOn != "" {
		parsed, err := domain.ParseRisk(*failOn)
		if err != nil {
			return exitError, err
		}
		threshold = parsed
	}

	write, err := a.reportWriter(*format, *all)
	if err != nil {
		return exitError, err
	}
	result, err := a.scanner.Run(ctx, a.store.Has)
	if err != nil {
		return exitError, err
	}
	if *record {
		// O relatório vale mais que o histórico: uma falha aqui só avisa.
		if err := a.history.Record(result, time.Now()); err != nil {
			_, _ = fmt.Fprintf(a.stderr, "aviso: falha ao gravar o histórico: %v\n", err)
		}
	}
	if err := write(result); err != nil {
		return exitError, err
	}
	if threshold != "" && result.Fails(threshold) {
		return exitFindings, nil
	}
	return exitOK, nil
}

func (a app) listHistory(args []string) error {
	flags := flag.NewFlagSet("history", flag.ContinueOnError)
	flags.SetOutput(a.stderr)
	format := flags.String("format", "terminal", "formato da saída: terminal ou json")
	limit := flags.Int("limit", 20, "quantos eventos mostrar, do mais novo para o mais antigo")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *limit < 1 {
		return errors.New("--limit precisa ser maior que zero")
	}
	saved, err := a.history.Load()
	if err != nil {
		return err
	}
	switch *format {
	case "json":
		return report.WriteHistoryJSON(a.stdout, saved.Latest(*limit))
	case "terminal":
		return report.WriteHistoryTerminal(a.stdout, saved.Latest(*limit))
	default:
		return invalidFormat(*format)
	}
}

func invalidFormat(format string) error {
	return fmt.Errorf("formato inválido %q: use terminal ou json", format)
}

func (a app) reportWriter(format string, all bool) (func(domain.Report) error, error) {
	switch format {
	case "json":
		return func(result domain.Report) error { return report.WriteJSON(a.stdout, result) }, nil
	case "terminal":
		options := report.TerminalOptions{Color: supportsColor(a.stdout), All: all}
		return func(result domain.Report) error { return report.WriteTerminal(a.stdout, result, options) }, nil
	default:
		return nil, invalidFormat(format)
	}
}

// trust só aceita uma porta exposta agora: um id digitado errado viraria uma
// confiança silenciosa em algo que ainda nem existe.
func (a app) trust(ctx context.Context, args []string) error {
	id, err := singleID("trust", args)
	if err != nil {
		return err
	}
	result, err := a.scanner.Run(ctx, a.store.Has)
	if err != nil {
		return err
	}
	isTarget := func(finding domain.Finding) bool { return finding.ID == id && finding.IsExposed() }
	if !slices.ContainsFunc(result.Findings, isTarget) {
		return fmt.Errorf("nenhuma porta exposta com o id %q (veja: fresta scan)", id)
	}
	return a.store.Add(id)
}

func (a app) untrust(args []string) error {
	id, err := singleID("untrust", args)
	if err != nil {
		return err
	}
	if !a.store.Has(id) {
		return fmt.Errorf("o id %q não está na lista de confiança (veja: fresta trusted)", id)
	}
	return a.store.Remove(id)
}

func (a app) listTrusted() error {
	for _, id := range a.store.IDs() {
		if _, err := fmt.Fprintln(a.stdout, id); err != nil {
			return err
		}
	}
	return nil
}

func singleID(command string, args []string) (string, error) {
	if len(args) != 1 {
		return "", fmt.Errorf("uso: fresta %s <id>", command)
	}
	return args[0], nil
}

// supportsColor segue a convenção de https://no-color.org.
func supportsColor(out io.Writer) bool {
	file, ok := out.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func printTo(out io.Writer, text string) int {
	if _, err := io.WriteString(out, text); err != nil {
		return exitError
	}
	return exitOK
}

func fail(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "erro: %v\n", err)
	return exitError
}
