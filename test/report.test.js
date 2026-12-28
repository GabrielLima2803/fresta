import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  findNew,
  parseReport,
  toDetails,
  toFirewallText,
  toHeadline,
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
  assert.match(toDetails(postgres).join(' '), /Risco alto · container pg.*Docker passa por cima/);
  assert.match(toDetails({ verdict: 'novo', risk: 'novo' }).join(' '), /Risco desconhecido/);
  assert.equal(toFirewallText({}), 'Estado do UFW desconhecido');
});

test('só notifica portas que surgiram depois da primeira leitura', () => {
  assert.deepEqual(findNew(reportWith(), null), []);
  assert.deepEqual(findNew(reportWith(), new Set()), [postgres]);
  assert.deepEqual(findNew(reportWith(), new Set([postgres.id])), []);
});
