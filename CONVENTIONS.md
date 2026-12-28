# Padrão de código do Fresta

Segue o [padrão do Winnow](https://github.com/GabrielLima2803/winnow/blob/main/CONVENTIONS.md),
adaptado para Go e GJS. **Se dá para automatizar, é automatizado:** `make check`
roda o que o CI roda.

Bases: [Effective Go](https://go.dev/doc/effective_go),
[Go Code Review Comments](https://go.dev/wiki/CodeReviewComments) e as
[regras de revisão de extensões do GNOME](https://gjs.guide/extensions/review-guidelines/review-guidelines.html).

## Estrutura

```
cmd/fresta/          entrada: repassa os argumentos e o código de saída
internal/
├── cli/             comandos e opções, sem regra de negócio
├── scan/            orquestra os coletores
├── collector/       adaptadores: /proc, UFW, firewalld e Docker → tipos do domínio
├── domain/          tipos e regras puras: veredito, risco e correção
├── trust/           lista de confiança em disco
├── history/         histórico de exposição em disco
├── jsonfile/        gravação atômica, usada pelos dois
└── report/          apresentação: JSON e terminal
extension/
├── lib/report.js    regras de apresentação puras, testadas no Node
├── lib/cli.js       executa o comando
└── ui/              widgets do GNOME
```

As dependências só apontam para dentro. **Nunca no sentido contrário.**

```
cli → scan → collector → domain
cli → report → domain
cli → trust → jsonfile
cli → history → domain, jsonfile
```

O JSON é o contrato entre o comando e a extensão. Remover um campo ou mudar o
sentido dele exige aumentar `schemaVersion` nos dois lados.

## Segurança

1. **Menor privilégio.** Nada pede root nem o grupo `docker`.
2. **Só observa.** Nenhum comando altera firewall, containers ou serviços. O
   socket do Docker só é aberto se o Docker já estiver rodando, porque conectar
   nele faria o systemd iniciá-lo.
3. **Falhe fechado.** O que não deu para analisar vai para `incomplete` e nunca
   vira "nenhuma porta exposta".
4. **Texto externo passa por `safeText()`** no coletor: nome de processo e labels
   de container são escolhidos por terceiros.
5. **O trecho para copiar só tem texto fixo, números e nomes de zona validados.**
   Nome de container nunca vira comando.
6. **Nada de shell.** Extensão e comando passam listas de argumentos. O único
   processo que o comando executa é o `busctl`, para consultar o firewalld, sem
   iniciar serviços nem pedir senha.
7. **Zero dependências em Go.** As de desenvolvimento têm versão exata, e as
   Actions são fixadas por hash.

## Extensão

- Tudo que `enable()` cria, `disable()` desfaz: timer, notificações e processos.
- `lib/report.js` não importa nada do GNOME. Lógica nova vai para lá, com teste.

## Testes

- O nome diz o comportamento: `TestDockerParadoNaoEAcordado`.
- Coletores são testados com saídas reais (`testdata/`), sem acessar a rede.
- Todo bug corrigido ganha um teste que falharia antes da correção.
- `make e2e` (UFW) e `make e2e-firewalld` confirmam, com firewalls e Docker reais,
  que o veredito bate com a rede.

## Git

[Conventional Commits](https://www.conventionalcommits.org/pt-br/), em português e
no imperativo: `feat(collector): adiciona suporte ao firewalld`.
