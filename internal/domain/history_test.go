package domain

import (
	"strings"
	"testing"
	"time"
)

func reportOf(port uint16, incomplete ...string) Report {
	endpoints := MergeEndpoints(nil, []PublishedPort{published("0.0.0.0", port, port)})
	return Report{Findings: Assess(endpoints, ufw(FirewallActive), nobody), Incomplete: incomplete}
}

func kinds(history History) string {
	var out []string
	for _, event := range history.Events {
		out = append(out, string(event.Kind))
	}
	return strings.Join(out, " ")
}

func TestHistorico(t *testing.T) {
	const dockerDown = "docker fora do ar"
	tests := map[string]struct {
		reports []Report
		want    string
	}{
		"a primeira leitura não finge saber a hora": {[]Report{reportOf(1)}, "present"},
		"sem mudança, sem evento":                   {[]Report{reportOf(1), reportOf(1)}, "present"},
		"abre":                                      {[]Report{{}, reportOf(1)}, "opened"},
		"fecha":                                     {[]Report{reportOf(1), {}}, "present closed"},
		"troca":                                     {[]Report{reportOf(1), reportOf(2)}, "present closed opened"},
		"falha passageira não vira fechamento": {
			[]Report{reportOf(1), {Incomplete: []string{dockerDown}}, reportOf(1), reportOf(1)}, "present",
		},
		"falha que persiste não esconde mudança": {
			[]Report{{}, reportOf(1, dockerDown), reportOf(1, dockerDown)}, "opened",
		},
		"sem acesso ao Docker desde o início também registra": {
			[]Report{reportOf(1, dockerDown), {Incomplete: []string{dockerDown}}}, "present closed",
		},
		"porta local não é exposição": {
			[]Report{{Findings: Assess(process("127.0.0.1", 1), ufw(FirewallActive), nobody)}}, "",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var history History
			for _, report := range tt.reports {
				history, _ = history.Record(report, time.Time{})
			}
			if got := kinds(history); got != tt.want {
				t.Errorf("eventos = %q, esperado %q", got, tt.want)
			}
		})
	}
}

func TestHistoricoTemLimiteEMostraOsMaisNovosPrimeiro(t *testing.T) {
	var history History
	for i := range maxEvents + 10 {
		history, _ = history.Record(reportOf(uint16(i+1)), time.Unix(int64(i), 0))
	}
	if len(history.Events) != maxEvents {
		t.Errorf("eventos = %d", len(history.Events))
	}
	latest := history.Latest(2)
	if len(latest) != 2 || latest[0].Kind != EventOpened || latest[0].Exposure.Port != maxEvents+10 {
		t.Errorf("mais novos = %+v", latest)
	}
	if got := (History{}).Latest(5); len(got) != 0 {
		t.Errorf("histórico vazio = %+v", got)
	}
}
