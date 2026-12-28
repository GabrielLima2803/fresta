# Segurança

## Como relatar uma falha

Use o [relato privado do GitHub](https://github.com/GabrielLima2803/fresta/security/advisories/new).
Não abra uma issue pública antes da correção. Relatos em português ou inglês são bem-vindos.

Ajuda muito dizer a versão (`fresta version`), a distribuição, o firewall em uso e
os passos para reproduzir.

## O que conta como falha

- O Fresta diz que uma porta está **bloqueada ou local, e ela está alcançável**.
  É o erro mais grave que ele pode cometer.
- Texto controlado por terceiros, como nome de container ou de processo, vira
  comando, esconde um alerta ou quebra o terminal.
- O comando ou a extensão altera o sistema, pede privilégio ou envia dados.

As [limitações conhecidas](README.pt-BR.md#modelo-de-ameaça) já estão documentadas. Se uma
delas for pior do que o texto diz, relate mesmo assim.

## Versões

Só a versão mais recente recebe correções.

## Como conferir um download

Os pacotes são gerados pelo GitHub Actions, com atestado de origem:

```bash
gh attestation verify fresta-linux-amd64.tar.gz --repo GabrielLima2803/fresta
```
