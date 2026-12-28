<div align="center">

# Fresta

[English](README.md) · Português

**Seu firewall está ativo. Seu banco pode estar exposto mesmo assim.**

Extensão do GNOME e comando de terminal que mostram as portas que o UFW ou o
firewalld não estão protegendo, e como fechar cada uma.

[![CI](https://github.com/GabrielLima2803/fresta/actions/workflows/ci.yml/badge.svg)](https://github.com/GabrielLima2803/fresta/actions/workflows/ci.yml)
![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![GNOME 46 a 51](https://img.shields.io/badge/GNOME-46%20a%2051-4A86CF?logo=gnome&logoColor=white)
[![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-green)](LICENSE)

<img src="docs/demo.gif" alt="Um container Redis é publicado na rede. O ícone do Fresta fica vermelho, uma notificação avisa que o Docker passou por cima do firewall, e o menu mostra a correção. Com o container recriado em 127.0.0.1, o ícone volta a ficar verde." width="840">

<sub>Extensão real no GNOME 48. O terminal é ilustrativo, e as varreduras vieram de firewalld e Docker reais em um laboratório isolado.</sub>

[O problema](#o-problema) · [O que ele faz](#o-que-ele-faz) · [Instalação](#instalação) · [No terminal](#no-terminal) · [Modelo de ameaça](#modelo-de-ameaça)

</div>

> _fresta_: abertura estreita por onde algo passa sem ser notado.

## O problema

Firewall ativo não quer dizer porta fechada. Há dois jeitos comuns de se enganar.

### O Docker passa por cima do firewall

Com o UFW ativo e bloqueando conexões de entrada, rode:

```bash
docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=dev postgres
```

O banco fica acessível para a rede inteira. O Docker redireciona o tráfego na
tabela `nat`, antes das regras do UFW, e isso está
[na documentação dele](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw).
O `ufw status` não mostra nada de errado.

Este repositório prova o comportamento com UFW e Docker reais, em namespaces
isolados, sem mexer no seu firewall ([`test/e2e/bypass.sh`](test/e2e/bypass.sh)):

```
$ make e2e
Do ponto de vista de um vizinho na rede, com o UFW ativo:
  ok container publicado em 0.0.0.0: alcancado
  ok container publicado em 127.0.0.1: bloqueado
  ok processo comum em 0.0.0.0: bloqueado
```

### A zona do firewalld já libera quase tudo

No Fedora Workstation, o firewalld vem ativo. Só que a zona padrão libera as portas
1025 a 65535, justamente onde ficam bancos e servidores de desenvolvimento:

```
$ fresta scan
Firewall: firewalld ativo
A zona FedoraWorkstation libera 64512 das 65535 portas TCP: nelas, o firewall não bloqueia nada.
```

Com firewalld, o Docker também passa por cima das zonas, a menos que você ligue o
`StrictForwardPorts`. O `make e2e-firewalld` prova os dois casos num container isolado
([`test/e2e/firewalld.sh`](test/e2e/firewalld.sh)).

## O que ele faz

- **Avisa quando o Docker passa por cima do firewall**, porta por porta.
- **Lê as regras do firewalld**, sem root em desktops, e diz qual zona libera cada porta.
- **Separa o que escuta só na Tailscale** do que está aberto na rede local.
- **Dá mais peso ao que é mais grave:** um Redis exposto é crítico, um servidor
  de desenvolvimento é médio.
- **Notifica só o que é novo.** Portas que você marcou como confiáveis param de alertar.
- **Guarda o histórico:** quando cada porta ficou exposta, quando deixou de ficar e
  qual container ou processo respondia por ela.
- **Entrega a correção pronta** para `docker run`, Compose ou `firewall-cmd`.
- **Não pede root nem o grupo `docker`**, que equivale a root. Sem acesso à API
  do Docker, ele descobre as portas pelos argumentos do `docker-proxy`.

| Ícone    | Significado                                                    |
| -------- | -------------------------------------------------------------- |
| Verde    | nenhuma porta exposta                                          |
| Amarelo  | só portas confiáveis expostas, ou a análise ficou incompleta   |
| Vermelho | há portas expostas que você não aprovou (o número diz quantas) |

<p align="center">
  <img src="docs/menu.png" alt="Menu do Fresta com o Redis exposto, o risco, o motivo e a correção pronta para copiar" width="400">
</p>

## Instalação

Baixe o pacote da [última release](https://github.com/GabrielLima2803/fresta/releases/latest).
Não precisa de root:

```bash
curl -LO https://github.com/GabrielLima2803/fresta/releases/latest/download/fresta-linux-amd64.tar.gz
tar xzf fresta-linux-amd64.tar.gz
./fresta-linux-amd64/install.sh
```

Em ARM, troque `amd64` por `arm64`. Para conferir a origem do pacote, veja o
[SECURITY.md](SECURITY.md#como-conferir-um-download).

Saia da sessão, entre de novo e ative:

```bash
gnome-extensions enable fresta@gabriellima2803.github.io
```

Testado no GNOME 46, 48, 50 e 51. As versões 47 e 49 devem funcionar, mas não foram testadas.

Para compilar, com Go 1.26+ e `make`: clone o repositório e rode `make install`.

## No terminal

A extensão é só a interface. O comando funciona sozinho, inclusive em servidores:

```bash
fresta scan                      # relatório legível
fresta scan --format json        # para outras ferramentas
fresta scan --fail-on high       # sai com código 1 se houver risco alto ou crítico
fresta trust <id>                # para de alertar sobre uma porta
fresta scan --record             # também guarda no histórico o que mudou
fresta history                   # mostra quando cada porta ficou exposta
```

## Modelo de ameaça

**Protege contra** engano: a porta que você abriu para testar e esqueceu, ou que
achou que o firewall cobria.

**Não protege contra** um invasor que já está na máquina, e **não bloqueia nada**:
ele só mostra e sugere.

Limitações conhecidas:

- **Regras próprias não são lidas.** Se você já corrigiu o Docker com regras na
  chain `DOCKER-USER` (ou com o [ufw-docker](https://github.com/chaifeng/ufw-docker)),
  o alerta continua. Ler essas regras exige root. Marque a porta como confiável.
- **Só conhece UFW e firewalld.** Com nftables puro, ele diz que não achou firewall.
- **UFW: "sujeita às regras" não quer dizer bloqueada.** Você pode ter liberado a
  porta, e a lista de regras exige root.
- **firewalld em servidores:** a política padrão só deixa administradores lerem as
  regras. Sem root, o Fresta avisa que não deu para saber; com `sudo fresta scan`,
  ele lê. Na política de desktop, como a do Fedora Workstation, não precisa.
- **firewalld: na dúvida, alerta.** Regras avançadas que liberam por origem viram
  "não deu para saber", e bloqueios só para uma origem ou só para IPv4 são ignorados.
  Regras diretas (`--direct`) não são lidas, porque exigem root: se uma delas abrir
  uma porta, o Fresta pode dizer "bloqueada" sem ela estar.
- **`StrictForwardPorts`:** o alerta sobre o Docker continua mesmo com essa opção do
  firewalld ligada, porque não dá para confirmar sem root que ela está valendo.
- **UFW e firewalld ativos juntos:** só as regras do firewalld são consideradas.
- **Tailscale:** as ACLs da sua rede não são consultadas. Uma máquina na mesma rede
  local ainda pode tentar chegar ao endereço da Tailscale por uma rota manual.
- **O serviço é um palpite** pela porta padrão, não uma inspeção.
- **UDP só aparece quando publicado pelo Docker.**
- **Docker abaixo da 28.0:** portas publicadas em `127.0.0.1` ainda podiam ser
  alcançadas por máquinas no mesmo segmento de rede
  ([moby#45610](https://github.com/moby/moby/issues/45610)). O Fresta não verifica a versão.
- **O histórico depende das verificações.** A hora é a de quem percebeu, não a da
  mudança: a extensão verifica a cada 15 segundos, e uma porta que abre e fecha
  nesse intervalo não aparece. Ele fica só na sua máquina, em
  `~/.local/state/fresta/history.json`, e quem controla o seu usuário pode apagá-lo.
- **Portas abertas com a tela bloqueada não geram notificação**, porque o GNOME
  desliga as extensões nessa hora. O ícone mostra o estado certo ao desbloquear.

## Como funciona

```
/proc/net/tcp ─┐
Docker API ────┼─► fresta (Go, sem dependências) ─► JSON ─► extensão (GJS)
ufw.conf ──────┤
firewalld ─────┘
```

O comando coleta e decide; a extensão só exibe. A estrutura e as regras do código
estão em [CONVENTIONS.md](CONVENTIONS.md).

## Projetos parecidos

- [Ports View](https://github.com/ScriptSmith/ports-view): lista todas as portas em
  escuta na barra do GNOME, separando locais de expostas.
- [ufw-docker](https://github.com/chaifeng/ufw-docker): corrige as regras para o UFW
  valer também para containers. É um bom próximo passo depois de um alerta.
- [OpenSnitch](https://github.com/evilsocket/opensnitch): firewall por aplicativo,
  focado em conexões de saída.

## Licença

[MIT](LICENSE)
