package collector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/GabrielLima2803/fresta/internal/domain"
)

const (
	firewalldName = "firewalld"
	firewalldBus  = "org.fedoraproject.FirewallD1"
	firewalldPath = "/org/fedoraproject/FirewallD1"
	zoneInterface = firewalldBus + ".zone"
	policyIface   = firewalldBus + ".policy"

	anyZone  = "ANY"
	hostZone = "HOST"
)

// Firewalld lê as regras do firewalld pelo D-Bus. Diferente do UFW, em desktops
// ele deixa qualquer usuário consultá-las. A política para servidores exige um
// administrador (ação config.info do polkit).
type Firewalld struct {
	BinaryPath string
	Proc       Proc
	// Interfaces lista as interfaces de rede ligadas, sem a loopback.
	Interfaces func() ([]string, error)
	// Query executa uma consulta e devolve o JSON do busctl.
	Query func(ctx context.Context, args ...string) ([]byte, error)
}

// State devolve o firewall ativo com Zones vazio se as regras não puderem ser
// lidas; nesse caso, o erro diz por quê.
func (f Firewalld) State(ctx context.Context) (domain.Firewall, error) {
	absent := domain.Firewall{Name: domain.FirewallNone, State: domain.FirewallAbsent}
	if _, err := os.Stat(f.BinaryPath); errors.Is(err, fs.ErrNotExist) {
		return absent, nil
	}
	firewall := domain.Firewall{Name: domain.Firewalld, State: domain.FirewallInactive}
	daemons, err := f.Proc.rootPIDs(firewalldName)
	if err != nil {
		firewall.State = domain.FirewallUnknown
		return firewall, err
	}
	if len(daemons) == 0 {
		return firewall, nil
	}

	firewall.State = domain.FirewallActive
	reader := ruleReader{ctx: ctx, query: f.Query}
	zones, err := reader.inboundZones(f.Interfaces)
	if err != nil {
		return firewall, err
	}
	firewall.Zones = zones
	firewall.FiltersContainers = reader.hasStrictForwardPorts()
	return firewall, nil
}

// Como o firewalld recusa uma consulta que o polkit não autorizou.
const notAuthorized = "Not Authorized(polkit)"

var errRulesNeedAdmin = errors.New("nesta máquina, só um administrador pode ler as regras do firewalld (use: sudo fresta scan)")

// QueryBus consulta o D-Bus do sistema com o busctl, que vem com o systemd.
//
// As opções garantem que uma consulta nunca inicia um serviço nem abre um
// pedido de senha.
func QueryBus(ctx context.Context, args ...string) ([]byte, error) {
	options := []string{"--system", "--json=short", "--auto-start=no", "--allow-interactive-authorization=no"}
	command := exec.CommandContext(ctx, "busctl", append(options, args...)...) // #nosec G204 -- sem shell
	output, err := command.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if strings.Contains(string(exit.Stderr), notAuthorized) {
			return nil, errRulesNeedAdmin
		}
		return nil, fmt.Errorf("busctl: %s", safeText(strings.TrimSpace(string(exit.Stderr))))
	}
	return output, err
}

type ruleReader struct {
	ctx   context.Context
	query func(ctx context.Context, args ...string) ([]byte, error)
}

// call chama um método e decodifica o único valor que ele devolve.
func (r ruleReader) call(result any, iface, method string, args ...string) error {
	arguments := append([]string{"call", firewalldBus, firewalldPath, iface, method}, args...)
	output, err := r.query(r.ctx, arguments...)
	if err != nil {
		return err
	}
	var reply struct{ Data []json.RawMessage }
	if err := json.Unmarshal(output, &reply); err != nil {
		return fmt.Errorf("resposta inválida de %s: %w", method, err)
	}
	if len(reply.Data) != 1 {
		return fmt.Errorf("resposta inesperada de %s", method)
	}
	return json.Unmarshal(reply.Data[0], result)
}

// hasStrictForwardPorts: versões antigas não têm a opção, e as novas só a mostram
// a um administrador. Sem resposta, vale o lado seguro: manter o alerta.
func (r ruleReader) hasStrictForwardPorts() bool {
	output, err := r.query(r.ctx, "get-property", firewalldBus, firewalldPath+"/config",
		firewalldBus+".config", "StrictForwardPorts")
	if err != nil {
		return false
	}
	var reply struct{ Data string }
	return json.Unmarshal(output, &reply) == nil && reply.Data == "yes"
}

type activeZone struct {
	Interfaces []string `json:"interfaces"`
	Sources    []string `json:"sources"`
}

// inboundZones reúne as zonas e políticas por onde alguém de fora pode chegar.
//
// Não importa em qual endereço o serviço escuta: um vizinho pode mandar pacotes
// para o IP de uma interface entrando por outra.
func (r ruleReader) inboundZones(listInterfaces func() ([]string, error)) ([]domain.Zone, error) {
	names, err := r.inboundZoneNames(listInterfaces)
	if err != nil {
		return nil, err
	}
	var zones []domain.Zone
	for _, name := range names {
		var settings ruleSettings
		if err := r.call(&settings, zoneInterface, "getZoneSettings2", "s", name); err != nil {
			return nil, err
		}
		zone, err := r.toZone(name, settings)
		if err != nil {
			return nil, err
		}
		zones = append(zones, zone)
	}
	policies, err := r.inboundPolicies(names)
	return append(zones, policies...), err
}

func (r ruleReader) inboundZoneNames(listInterfaces func() ([]string, error)) ([]string, error) {
	var fallback string
	if err := r.call(&fallback, firewalldBus, "getDefaultZone"); err != nil {
		return nil, err
	}
	var active map[string]activeZone
	if err := r.call(&active, zoneInterface, "getActiveZones"); err != nil {
		return nil, err
	}
	interfaces, err := listInterfaces()
	if err != nil {
		return nil, err
	}
	interfaces = slices.DeleteFunc(interfaces, isGuestInterface)

	var names []string
	zoneByInterface := map[string]string{}
	for name, zone := range active {
		if len(zone.Sources) > 0 {
			names = append(names, name)
		}
		for _, iface := range zone.Interfaces {
			zoneByInterface[iface] = name
		}
	}
	for _, iface := range interfaces {
		names = append(names, cmp.Or(zoneByInterface[iface], fallback))
	}
	if len(names) == 0 {
		names = []string{fallback} // sem rede agora: vale a zona da próxima conexão
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

var dockerBridge = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

// isGuestInterface reconhece redes internas de containers e VMs. A zona "docker"
// aceita tudo, mas por ela só chegam os containers desta máquina.
func isGuestInterface(name string) bool {
	return dockerBridge.MatchString(name) ||
		slices.ContainsFunc([]string{"docker", "podman", "veth", "virbr", "vnet"}, func(prefix string) bool {
			return strings.HasPrefix(name, prefix)
		})
}

func (r ruleReader) inboundPolicies(zoneNames []string) ([]domain.Zone, error) {
	var active map[string]struct {
		Ingress []string `json:"ingress_zones"`
		Egress  []string `json:"egress_zones"`
	}
	if err := r.call(&active, policyIface, "getActivePolicies"); err != nil {
		return nil, err
	}
	var policies []domain.Zone
	for name, policy := range active {
		isInbound := slices.ContainsFunc(policy.Ingress, func(zone string) bool {
			return zone == anyZone || slices.Contains(zoneNames, zone)
		})
		if !isInbound || !slices.Contains(policy.Egress, hostZone) {
			continue
		}
		var settings ruleSettings
		if err := r.call(&settings, policyIface, "getPolicySettings", "s", name); err != nil {
			return nil, err
		}
		converted, err := r.toZone(name, settings)
		if err != nil {
			return nil, err
		}
		converted.IsPolicy = true
		policies = append(policies, converted)
	}
	// Ordem estável: a extensão só redesenha o menu quando a saída muda.
	slices.SortFunc(policies, func(a, b domain.Zone) int { return strings.Compare(a.Name, b.Name) })
	return policies, nil
}
