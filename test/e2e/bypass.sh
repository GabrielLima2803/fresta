#!/usr/bin/env bash
# Prova de ponta a ponta, com UFW e Docker reais:
#   1. o UFW bloqueia um processo comum, mas não uma porta publicada pelo Docker
#   2. o fresta, sem root, dá o veredito certo para cada caso
#
# Tudo roda em namespaces próprios de rede, montagem e processos: as regras de
# firewall e o Docker da máquina não são tocados. Precisa de root.
set -euo pipefail

readonly HOST_IP=192.168.77.1
readonly NEIGHBOR_IP=192.168.77.2

main() {
  local root
  root=$(cd "$(dirname "$0")/../.." && pwd)
  [[ $EUID -eq 0 ]] || { echo "rode com sudo" >&2; exit 2; }
  for tool in dockerd ufw jq ip setpriv; do
    command -v "$tool" >/dev/null || { echo "faltando: $tool" >&2; exit 2; }
  done

  WORK=$(mktemp -d /var/tmp/fresta-e2e.XXXXXX)
  trap 'rm -rf "$WORK"' EXIT
  chmod 755 "$WORK"
  cp "$root/bin/fresta" "$root/bin/listener" "$WORK/"
  export WORK
  unshare --net --mount --pid --fork --mount-proc bash "$0" --isolated
}

isolated() {
  mount --make-rprivate /
  mount -t tmpfs tmpfs /run # esconde o docker.sock da máquina
  # Herdadas da sessão, apontariam para o /run escondido ou para outro Docker.
  unset XDG_RUNTIME_DIR DOCKER_HOST DOCKER_CONTEXT
  cp -a /etc/ufw "$WORK/ufw"
  mount --bind "$WORK/ufw" /etc/ufw

  ip link set lo up
  ip netns add neighbor
  ip link add eth0 type veth peer name eth0 netns neighbor
  ip address add "$HOST_IP/24" dev eth0
  ip link set eth0 up
  ip -n neighbor address add "$NEIGHBOR_IP/24" dev eth0
  ip -n neighbor link set eth0 up

  ufw --force enable >/dev/null
  start_docker
  tar -C "$WORK" -c listener | docker import -c 'ENTRYPOINT ["/listener"]' - postgres:e2e >/dev/null
  docker run -d --name exposed -p 5432:5432 postgres:e2e 5432 >/dev/null
  docker run -d --name local -p 127.0.0.1:5433:5432 postgres:e2e 5432 >/dev/null
  "$WORK/listener" 9999 &
  sleep 1

  echo "Do ponto de vista de um vizinho na rede, com o UFW ativo:"
  expect "container publicado em 0.0.0.0" alcancado "$(knock 5432)"
  expect "container publicado em 127.0.0.1" bloqueado "$(knock 5433)"
  expect "processo comum em 0.0.0.0" bloqueado "$(knock 9999)"

  echo "Veredito do fresta, sem root e sem o grupo docker:"
  local report
  report=$(setpriv --reuid 65534 --regid 65534 --clear-groups \
    env XDG_CONFIG_HOME=/nonexistent "$WORK/fresta" scan --format json)
  expect "container publicado em 0.0.0.0" bypass "$(verdict 5432 <<<"$report")"
  expect "container publicado em 127.0.0.1" local "$(verdict 5433 <<<"$report")"
  expect "processo comum em 0.0.0.0" filtered "$(verdict 9999 <<<"$report")"
}

start_docker() {
  dockerd --data-root "$WORK/docker" >"$WORK/dockerd.log" 2>&1 &
  for _ in $(seq 60); do
    docker info >/dev/null 2>&1 && return
    sleep 0.5
  done
  cat "$WORK/dockerd.log" >&2
  return 1
}

knock() {
  ip netns exec neighbor timeout 2 bash -c "head -n1 </dev/tcp/$HOST_IP/$1" 2>/dev/null || echo bloqueado
}

verdict() {
  jq -r --argjson port "$1" '.findings[] | select(.port == $port) | .verdict'
}

expect() {
  if [[ $2 != "$3" ]]; then
    echo "  FALHOU $1: esperado $2, obtido ${3:-nada}" >&2
    exit 1
  fi
  echo "  ok $1: $3"
}

if [[ ${1:-} == --isolated ]]; then isolated; else main; fi
