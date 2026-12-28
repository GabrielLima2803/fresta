<div align="center">

# Fresta

**Seu firewall está ativo. Seu banco está exposto mesmo assim.**
Um ícone na barra do GNOME que mostra o que o UFW não está protegendo.

<img src="docs/menu.png" alt="Menu do Fresta: Redis e PostgreSQL expostos por cima do firewall, com a correção pronta para copiar" width="420">

</div>

> _fresta_: abertura estreita por onde algo passa sem ser notado.

## O problema

Com o UFW ativo e bloqueando conexões de entrada, rode:

```bash
docker run -d -p 5432:5432 postgres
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

## O que ele faz

- **Avisa quando o Docker passa por cima do UFW**, porta por porta.
- **Dá mais peso ao que é mais grave:** um Redis exposto é crítico, um servidor
  de desenvolvimento é médio.
- **Notifica só o que é novo.** Portas que você marcou como confiáveis param de alertar.
- **Entrega a correção pronta** para `docker run` ou Compose.
- **Não pede root nem o grupo `docker`**, que equivale a root. Sem acesso à API
  do Docker, ele descobre as portas pelos argumentos do `docker-proxy`.

| Ícone       | Significado                                                    |
| ----------- | -------------------------------------------------------------- |
| 🟢 verde    | nenhuma porta exposta                                          |
| 🟡 amarelo  | só portas confiáveis expostas, ou a análise ficou incompleta   |
| 🔴 vermelho | há portas expostas que você não aprovou (o número diz quantas) |

## Instalação

Precisa de Go 1.26+, GNOME Shell 46 a 51 e `make`.

```bash
git clone https://github.com/GabrielLima2803/fresta.git
cd fresta
make install
```

Saia da sessão, entre de novo e ative:

```bash
gnome-extensions enable fresta@gabriellima2803.github.io
```

Testado no GNOME 46, 50 e 51. As versões 47 a 49 devem funcionar, mas não foram testadas.

## No terminal

A extensão é só a interface. O comando funciona sozinho, inclusive em servidores:

```bash
fresta scan                      # relatório legível
fresta scan --format json        # para outras ferramentas
fresta scan --fail-on high       # sai com código 1 se houver risco alto ou crítico
fresta trust <id>                # para de alertar sobre uma porta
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
- **Só conhece o UFW.** Com firewalld ou nftables puro, ele diz "UFW não instalado".
- **"Sujeita às regras do UFW" não quer dizer bloqueada:** você pode ter liberado
  a porta, e a lista de regras também exige root.
- **O serviço é um palpite** pela porta padrão, não uma inspeção.
- **UDP só aparece quando publicado pelo Docker.**
- **Docker abaixo da 28.0:** portas publicadas em `127.0.0.1` ainda podiam ser
  alcançadas por máquinas no mesmo segmento de rede
  ([moby#45610](https://github.com/moby/moby/issues/45610)). O Fresta não verifica a versão.
- **Portas abertas com a tela bloqueada não geram notificação**, porque o GNOME
  desliga as extensões nessa hora. O ícone mostra o estado certo ao desbloquear.

## Como funciona

```
/proc/net/tcp ─┐
Docker API ────┼─► fresta (Go, sem dependências) ─► JSON ─► extensão (GJS)
ufw.conf ──────┘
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
