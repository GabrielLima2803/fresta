package domain

import (
	"fmt"
	"slices"
	"strings"
)

// Risk é o estrago esperado se um estranho alcançar o serviço.
type Risk string

const (
	RiskLow      Risk = "low"
	RiskMedium   Risk = "medium"
	RiskHigh     Risk = "high"
	RiskCritical Risk = "critical"
)

var riskOrder = []Risk{RiskLow, RiskMedium, RiskHigh, RiskCritical}

// AtLeast compara a gravidade de dois riscos.
func (r Risk) AtLeast(other Risk) bool {
	return slices.Index(riskOrder, r) >= slices.Index(riskOrder, other)
}

func ParseRisk(value string) (Risk, error) {
	risk := Risk(value)
	if !slices.Contains(riskOrder, risk) {
		return "", fmt.Errorf("risco inválido %q: use low, medium, high ou critical", value)
	}
	return risk, nil
}

type Service struct {
	Name string
	Risk Risk
}

// Critério do catálogo:
//   - critical: costuma aceitar comandos sem senha na configuração padrão
//   - high: guarda dados ou dá controle, mas pede autenticação
//   - low: feito para ficar exposto
//
// O que não está aqui é medium. Um medium só entra para dar nome à porta.
var serviceByPort = map[uint16]Service{
	2375:  {"Docker API", RiskCritical},
	2379:  {"etcd", RiskCritical},
	6379:  {"Redis", RiskCritical},
	10250: {"Kubelet", RiskCritical},
	11211: {"Memcached", RiskCritical},
	11434: {"Ollama", RiskCritical},
	27017: {"MongoDB", RiskCritical},

	445:   {"SMB", RiskHigh},
	1433:  {"SQL Server", RiskHigh},
	1521:  {"Oracle", RiskHigh},
	3306:  {"MySQL", RiskHigh},
	3389:  {"RDP", RiskHigh},
	5432:  {"PostgreSQL", RiskHigh},
	5672:  {"RabbitMQ", RiskHigh},
	5900:  {"VNC", RiskHigh},
	5984:  {"CouchDB", RiskHigh},
	8888:  {"Jupyter", RiskHigh},
	9092:  {"Kafka", RiskHigh},
	9200:  {"Elasticsearch", RiskHigh},
	15672: {"RabbitMQ (painel)", RiskHigh},

	631:  {"CUPS (impressão)", RiskMedium},
	5355: {"LLMNR", RiskMedium},

	22:  {"SSH", RiskLow},
	53:  {"DNS", RiskLow},
	80:  {"HTTP", RiskLow},
	443: {"HTTPS", RiskLow},
}

// IdentifyService usa a porta de dentro do container quando existe: um Postgres
// publicado como 15432 continua sendo um Postgres.
//
// É um palpite pela porta padrão, não uma inspeção do que responde nela.
func IdentifyService(endpoint Endpoint) Service {
	port := endpoint.Port
	if endpoint.Container != nil {
		port = endpoint.Container.Port
	}
	if service, ok := serviceByPort[port]; ok {
		return service
	}
	return Service{Name: fallbackName(endpoint), Risk: RiskMedium}
}

func fallbackName(endpoint Endpoint) string {
	if endpoint.Container != nil && endpoint.Container.Image != "" {
		return shortImageName(endpoint.Container.Image)
	}
	if endpoint.Process != nil && endpoint.Process.Name != "" {
		return endpoint.Process.Name
	}
	return "serviço desconhecido"
}

// shortImageName reduz "ghcr.io/acme/api:1.2" a "api".
func shortImageName(image string) string {
	name := image[strings.LastIndex(image, "/")+1:]
	name, _, _ = strings.Cut(name, "@")
	name, _, _ = strings.Cut(name, ":")
	return name
}
