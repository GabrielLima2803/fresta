// Regras de apresentação puras, sem importar nada do GNOME: testadas com node --test.

const SCHEMA_VERSION = 1;

const PANEL_BY_STATUS = {
  safe: { icon: 'security-high-symbolic', style: 'fresta-safe' },
  trusted: { icon: 'security-medium-symbolic', style: 'fresta-warning' },
  unknown: { icon: 'security-medium-symbolic', style: 'fresta-warning' },
  exposed: { icon: 'security-low-symbolic', style: 'fresta-danger' },
};

const FIREWALL_NAMES = { ufw: 'UFW', firewalld: 'firewalld' };

const FIREWALL_TEXTS = {
  active: (name) => `${name} ativo`,
  inactive: (name) => `${name} desligado`,
  absent: () => 'Nenhum firewall encontrado (UFW ou firewalld)',
  unknown: (name) => `Estado do ${name} desconhecido`,
};

const VERDICT_TEXTS = {
  allowed: ({ name, zones }) => `O ${name} está ativo, mas a zona ${zones} libera esta porta.`,
  bypass: ({ name }) => `O ${name} está ativo, mas o Docker passa por cima dele nesta porta.`,
  vpn: () => 'Quem está na sua rede Tailscale pode conectar.',
  open: () => 'Qualquer máquina que alcance esta na rede pode conectar.',
  unknown: () => 'Exposta, e não deu para saber se o firewall protege.',
};

const EVENT_TEXTS = {
  present: 'já estava exposta',
  opened: 'ficou exposta',
  closed: 'deixou de ficar exposta',
};

const RISK_TEXTS = { critical: 'crítico', high: 'alto', medium: 'médio', low: 'baixo' };

export const ERROR_PANEL = { icon: 'dialog-warning-symbolic', style: 'fresta-warning', count: 0 };

function parseOutput(text) {
  const output = JSON.parse(text);
  if (output?.schemaVersion !== SCHEMA_VERSION) {
    throw new Error('o comando fresta e a extensão são de versões diferentes: instale os dois de novo');
  }
  return output;
}

/** Lê a saída do comando. Formato desconhecido é erro, nunca "nenhuma porta". */
export function parseReport(text) {
  const report = parseOutput(text);
  const isValid =
    Object.hasOwn(PANEL_BY_STATUS, report.status) &&
    Array.isArray(report.findings) &&
    Array.isArray(report.incomplete);
  if (!isValid) throw new Error('relatório do fresta em formato inesperado');
  return report;
}

export function parseHistory(text) {
  const { events } = parseOutput(text);
  if (!Array.isArray(events)) throw new Error('histórico do fresta em formato inesperado');
  return events;
}

/** `now` vem de fora para o texto ser testável. */
export function toEventText({ time, kind, exposure }, now = new Date()) {
  const date = new Date(time);
  const isToday = date.toDateString() === now.toDateString();
  const clock = date.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
  const day = date.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' });
  const owner = exposure.owner && exposure.owner !== exposure.service ? ` (${exposure.owner})` : '';
  const what = EVENT_TEXTS[kind] ?? 'mudou';
  return `${isToday ? clock : `${day} ${clock}`} · ${toTitle(exposure)}${owner} ${what}`;
}

export function findingsNeedingAttention(report) {
  return report.findings.filter((finding) => finding.exposed && !finding.trusted);
}

export function trustedFindings(report) {
  return report.findings.filter((finding) => finding.exposed && finding.trusted);
}

export function toPanel(report) {
  return { ...PANEL_BY_STATUS[report.status], count: findingsNeedingAttention(report).length };
}

export function toHeadline(report) {
  const pending = findingsNeedingAttention(report);
  const bypassed = pending.filter((finding) => finding.verdict === 'bypass').length;
  if (bypassed > 0) return `${countPorts(bypassed)} por cima do firewall`;
  const isAllAllowed = pending.length > 0 && pending.every((finding) => finding.verdict === 'allowed');
  if (isAllAllowed) return `${countPorts(pending.length)} com o firewall ativo`;
  if (pending.length > 0) return `${countPorts(pending.length)} na rede`;
  if (report.status === 'unknown') return 'Análise incompleta';
  if (report.status === 'trusted') return 'Só portas confiáveis expostas';
  return 'Nenhuma porta exposta';
}

function countPorts(count) {
  return count === 1 ? '1 porta exposta' : `${count} portas expostas`;
}

export function toFirewallText({ firewall }) {
  const describe = FIREWALL_TEXTS[firewall?.state] ?? FIREWALL_TEXTS.unknown;
  return describe(toFirewallName(firewall));
}

/** Avisos sobre o próprio firewall, como uma zona que libera quase tudo. */
export function toNotices({ firewall }) {
  return firewall?.notices ?? [];
}

function toFirewallName(firewall) {
  return FIREWALL_NAMES[firewall?.name] ?? 'firewall';
}

export function toTitle(finding) {
  return `${finding.port} · ${finding.service}`;
}

export function toDetails(finding, firewall) {
  const describe = VERDICT_TEXTS[finding.verdict] ?? VERDICT_TEXTS.unknown;
  return [
    `Risco ${RISK_TEXTS[finding.risk] ?? 'desconhecido'} · ${toOwner(finding)}`,
    describe({ name: toFirewallName(firewall), zones: finding.zones?.join(', ') }),
  ];
}

function toOwner({ container, process }) {
  if (container?.name) return `container ${container.name}`;
  if (container) return 'container não identificado';
  if (process) return `processo ${process.name}`;
  return 'processo não identificado';
}

/**
 * Achados que ainda não foram vistos. `seenIds` nulo é a primeira leitura: o
 * ícone já mostra o estado, e notificar tudo a cada login viraria ruído.
 */
export function findNew(report, seenIds) {
  if (seenIds === null) return [];
  return findingsNeedingAttention(report).filter((finding) => !seenIds.has(finding.id));
}
