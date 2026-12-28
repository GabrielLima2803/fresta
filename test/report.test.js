import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  findNew,
  parseHistory,
  parseReport,
  toDetails,
  toEventText,
  toFirewallText,
  toHeadline,
  toNotices,
  toPanel,
  toTitle,
} from '../extension/lib/report.js';

const postgres = {
  id: 'tcp/5432/all/container:pg@postgres:16',
  port: 5432,
  service: 'PostgreSQL',
  risk: 'high',
  verdict: 'bypass',
  exposed: true,
  trusted: false,
  container: { name: 'pg', image: 'postgres:16', port: 5432 },
};
const local = { id: 'tcp/1/local/process:x', port: 1, service: 'x', verdict: 'local', exposed: false };

function reportWith(overrides) {
  return {
    schemaVersion: 1,
    status: 'exposed',
    firewall: { name: 'ufw', state: 'active' },
    findings: [postgres, local],
    incomplete: [],
    ...overrides,
  };
}

test('recusa relatório de outra versão ou em formato inesperado', () => {
  for (const invalid of [
    { schemaVersion: 2 },
    { status: 'toString' },
    { findings: null },
    { incomplete: 1 },
  ]) {
    assert.throws(() => parseReport(JSON.stringify(reportWith(invalid))));
  }
  assert.throws(() => parseReport('null'));
  assert.throws(() => parseReport(''));
  assert.equal(parseReport(JSON.stringify(reportWith())).status, 'exposed');
});

test('o ícone conta só o que é exposto e não confiável', () => {
  assert.deepEqual(toPanel(reportWith()), {
    icon: 'security-low-symbolic',
    style: 'fresta-danger',
    count: 1,
  });
  const trusted = reportWith({ status: 'trusted', findings: [{ ...postgres, trusted: true }] });
  assert.equal(toPanel(trusted).count, 0);
});

test('o título destaca o que passa por cima do firewall', () => {
  const open = { ...postgres, id: 'b', verdict: 'open' };
  assert.equal(toHeadline(reportWith()), '1 porta exposta por cima do firewall');
  assert.equal(
    toHeadline(reportWith({ findings: [open, { ...open, id: 'c' }] })),
    '2 portas expostas na rede',
  );
  assert.equal(toHeadline(reportWith({ status: 'safe', findings: [] })), 'Nenhuma porta exposta');
  assert.equal(toHeadline(reportWith({ status: 'unknown', findings: [] })), 'Análise incompleta');
});

test('descreve o achado e tolera valores desconhecidos', () => {
  assert.equal(toTitle(postgres), '5432 · PostgreSQL');
  const { firewall } = reportWith();
  assert.match(
    toDetails(postgres, firewall).join(' '),
    /Risco alto · container pg.*UFW está ativo, mas o Docker passa por cima/,
  );
  assert.match(
    toDetails({ verdict: 'novo', risk: 'novo' }).join(' '),
    /Risco desconhecido.*não deu para saber/,
  );
  assert.equal(toFirewallText({}), 'Estado do firewall desconhecido');
  assert.deepEqual(toNotices({}), []);
});

test('com firewalld, diz qual zona libera a porta', () => {
  const allowed = { ...postgres, verdict: 'allowed', zones: ['FedoraWorkstation'] };
  const report = reportWith({
    firewall: { name: 'firewalld', state: 'active', notices: ['zona permissiva'] },
    findings: [allowed],
  });
  assert.equal(toFirewallText(report), 'firewalld ativo');
  assert.deepEqual(toNotices(report), ['zona permissiva']);
  assert.equal(toHeadline(report), '1 porta exposta com o firewall ativo');
  const mixed = { ...report, findings: [allowed, { ...allowed, id: 'v', verdict: 'vpn' }] };
  assert.equal(toHeadline(mixed), '2 portas expostas na rede', 'o título conta o mesmo que o ícone');
  assert.match(toDetails(allowed, report.firewall).join(' '), /a zona FedoraWorkstation libera esta porta/);
});

test('só notifica portas que surgiram depois da primeira leitura', () => {
  assert.deepEqual(findNew(reportWith(), null), []);
  assert.deepEqual(findNew(reportWith(), new Set()), [postgres]);
  assert.deepEqual(findNew(reportWith(), new Set([postgres.id])), []);
});

test('descreve o histórico, com a data só quando não é de hoje', () => {
  const now = new Date(2026, 11, 28, 18, 0);
  const event = {
    time: new Date(2026, 11, 28, 9, 5).toISOString(),
    kind: 'opened',
    exposure: { port: 6379, service: 'Redis', owner: 'cache' },
  };
  assert.equal(toEventText(event, now), '09:05 · 6379 · Redis (cache) ficou exposta');
  const old = { ...event, time: new Date(2026, 11, 27, 9, 5).toISOString(), kind: 'closed' };
  assert.equal(toEventText(old, now), '27/12 09:05 · 6379 · Redis (cache) deixou de ficar exposta');
  const unnamed = { ...event, exposure: { port: 8899, service: 'python3', owner: 'python3' } };
  assert.equal(toEventText(unnamed, now), '09:05 · 8899 · python3 ficou exposta', 'não repete o nome');
  assert.throws(() => parseHistory('{"schemaVersion":1}'));
  assert.throws(() => parseHistory('{"schemaVersion":2,"events":[]}'));
});
