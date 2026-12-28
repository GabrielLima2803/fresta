#!/usr/bin/env bash
# Prova de ponta a ponta com firewalld e Docker reais. Roda dentro do container
# montado por `make e2e-firewalld`, nunca direto na máquina.
#
# Cada caso compara duas coisas: se um vizinho na rede alcança a porta e o que o
# fresta, sem root, diz sobre ela.
set -euo pipefail

readonly HOST_IP=192.168.77.1
readonly NEIGHBOR_IP=192.168.77.2

main() {
  [[ -d /lab && -f /.dockerenv ]] || { echo "rode com: make e2e-firewalld" >&2; exit 2; }
  create_neighbor
  start_firewalld
  start_docker
  tar -C /lab -c listener | docker import -c 'ENTRYPOINT ["/listener"]' - postgres:e2e >/dev/null
  docker run -d -p 5432:5432 postgres:e2e 5432 >/dev/null
  docker run -d -p 127.0.0.1:5433:5432 postgres:e2e 5432 >/dev/null
  /lab/listener 9999 &
  sleep 1

  firewall-cmd --quiet --set-default-zone=public
  echo "Política de servidor, que esconde as regras de quem não é root:"
  use_polkit_policy server
  expect 9999 bloqueado unknown "processo em 0.0.0.0, sem root"
  expect_equal blocked "$(/lab/fresta scan --format json | verdict 9999)" "processo em 0.0.0.0, com root"

  echo "Política de desktop, zona public, que só libera serviços específicos:"
  use_polkit_policy desktop
  expect 5432 alcancado bypass "container em 0.0.0.0"
  expect 5433 bloqueado local "container em 127.0.0.1"
  expect 9999 bloqueado blocked "processo em 0.0.0.0"

  echo "Zona FedoraWorkstation, o padrão do Fedora Workstation:"
  firewall-cmd --quiet --set-default-zone=FedoraWorkstation
  expect 9999 alcancado allowed "processo em 0.0.0.0"

  echo "Depois de aplicar a correção sugerida pelo fresta:"
  scan | jq -r '.findings[] | select(.port == 9999) | .fix.snippet' | sed 's/^sudo //' >/tmp/fix.sh
  bash /tmp/fix.sh >/dev/null
  expect 9999 bloqueado blocked "processo em 0.0.0.0"
  firewall-cmd --quiet --reload
  expect 9999 bloqueado blocked "e continua após recarregar"

  echo "Zona public, com regras que abrem a porta por outro caminho:"
  firewall-cmd --quiet --set-default-zone=public
  expect 9999 bloqueado blocked "processo sem regra"
  firewall-cmd --quiet --add-rich-rule='rule port port="9999" protocol="tcp" reject'
  firewall-cmd --quiet --add-forward-port=port=8080:proto=tcp:toport=9999
  expect_equal alcancado "$(knock 8080)" "vizinho chega pelo redirecionamento da 8080"
  expect_equal allowed "$(scan | verdict 9999)" "porta bloqueada, mas com redirecionamento"
  firewall-cmd --quiet --reload
  firewall-cmd --quiet --add-protocol=6
  expect 9999 alcancado allowed "protocolo liberado pelo número"
}

create_neighbor() {
  ip netns add neighbor
  ip link add lab0 type veth peer name eth0 netns neighbor
  ip address add "$HOST_IP/24" dev lab0
  ip link set lab0 up
  ip -n neighbor address add "$NEIGHBOR_IP/24" dev eth0
  ip -n neighbor link set eth0 up
}

start_firewalld() {
  mkdir -p /run/dbus
  dbus-daemon --system --fork
  firewalld --nofork >/tmp/firewalld.log 2>&1 &
  wait_for firewall-cmd --state || { cat /tmp/firewalld.log >&2; return 1; }
}

start_docker() {
  # Com cgroup v2, a raiz não pode ter processos para o Docker criar os dele.
  mkdir -p /sys/fs/cgroup/init
  xargs -rn1 </sys/fs/cgroup/cgroup.procs >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
  dockerd >/tmp/dockerd.log 2>&1 &
  wait_for docker info || { tail -n 30 /tmp/dockerd.log >&2; return 1; }
}

# O polkitd só relê a política ao iniciar ou quando percebe a troca do arquivo.
use_polkit_policy() {
  ln -sf "org.fedoraproject.FirewallD1.$1.policy.choice" \
    /usr/share/polkit-1/actions/org.fedoraproject.FirewallD1.policy
  pkill -x polkitd || true
  while pgrep -x polkitd >/dev/null; do sleep 0.1; done
  /usr/lib/polkit-1/polkitd --no-debug >/tmp/polkitd.log 2>&1 &
  wait_for busctl --system status org.freedesktop.PolicyKit1
}

wait_for() {
  for _ in $(seq 40); do
    "$@" >/dev/null 2>&1 && return
    sleep 0.5
  done
  return 1
}

scan() {
  setpriv --reuid 65534 --regid 65534 --clear-groups \
    env XDG_CONFIG_HOME=/nonexistent /lab/fresta scan --format json
}

knock() {
  ip netns exec neighbor timeout 2 bash -c "head -n1 </dev/tcp/$HOST_IP/$1" 2>/dev/null || echo bloqueado
}

verdict() {
  jq -r --argjson port "$1" '[.findings[] | select(.port == $port) | .verdict] | unique | join(",")'
}

expect_equal() {
  [[ $1 == "$2" ]] || { echo "  FALHOU $3: esperado $1, obtido ${2:-nada}" >&2; exit 1; }
  echo "  ok $3: $2"
}

expect() {
  local port=$1 reach=$2 verdict=$3 name=$4 got_reach got_verdict
  got_reach=$(knock "$port")
  got_verdict=$(scan | verdict "$port")
  if [[ $got_reach != "$reach" || $got_verdict != "$verdict" ]]; then
    echo "  FALHOU $name: esperado $reach/$verdict, obtido $got_reach/${got_verdict:-nada}" >&2
    scan | jq -c '.firewall, .incomplete' >&2
    exit 1
  fi
  echo "  ok $name: $reach na rede, fresta diz $verdict"
}

main
