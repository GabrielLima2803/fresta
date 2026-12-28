// Regras de apresentação puras, sem importar nada do GNOME: testadas com node --test.

const SCHEMA_VERSION = 1;

const PANEL_BY_STATUS = {
  safe: { icon: 'security-high-symbolic', style: 'fresta-safe' },
  trusted: { icon: 'security-medium-symbolic', style: 'fresta-warning' },
  unknown: { icon: 'security-medium-symbolic', style: 'fresta-warning' },
  exposed: { icon: 'security-low-symbolic', style: 'fresta-danger' },
};

const FIREWALL_TEXTS = {
  active: 'UFW ativo',
  inactive: 'UFW desligado',
  absent: 'UFW não instalado',
  unknown: 'Estado do UFW desconhecido',
};

const VERDICT_TEXTS = {
  bypass: 'O UFW está ativo, mas o Docker passa por cima dele nesta porta.',
  open: 'Qualquer máquina que alcance esta na rede pode conectar.',
  unknown: 'Exposta, e não deu para saber se o UFW protege.',
};

const RISK_TEXTS = { critical: 'crítico', high: 'alto', medium: 'médio', low: 'baixo' };

export const ERROR_PANEL = { icon: 'dialog-warning-symbolic', style: 'fresta-warning', count: 0 };

/** Lê a saída do comando. Formato desconhecido é erro, nunca "nenhuma porta". */
export function parseReport(text) {
  const report = JSON.parse(text);
  if (report?.schemaVersion !== SCHEMA_VERSION) {
    throw new Error('o comando fresta e a extensão são de versões diferentes: rode "make install"');
  }
  const isValid =
    Object.hasOwn(PANEL_BY_STATUS, report.status) &&
    Array.isArray(report.findings) &&
    Array.isArray(report.incomplete);
  if (!isValid) throw new Error('relatório do fresta em formato inesperado');
  return report;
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
  if (pending.length > 0) return `${countPorts(pending.length)} na rede`;
  if (report.status === 'unknown') return 'Análise incompleta';
  if (report.status === 'trusted') return 'Só portas confiáveis expostas';
  return 'Nenhuma porta exposta';
}

function countPorts(count) {
  return count === 1 ? '1 porta exposta' : `${count} portas expostas`;
}

export function toFirewallText(report) {
  return FIREWALL_TEXTS[report.firewall?.state] ?? FIREWALL_TEXTS.unknown;
}

export function toTitle(finding) {
  return `${finding.port} · ${finding.service}`;
}

export function toDetails(finding) {
  return [
    `Risco ${RISK_TEXTS[finding.risk] ?? 'desconhecido'} · ${toOwner(finding)}`,
    VERDICT_TEXTS[finding.verdict] ?? VERDICT_TEXTS.unknown,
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
