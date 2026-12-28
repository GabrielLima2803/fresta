# Laboratório do make e2e-firewalld: firewalld e Docker reais, sem tocar nos da máquina.
FROM fedora:44
RUN dnf install --assumeyes --setopt=install_weak_deps=False \
      dbus-daemon docker-cli firewalld iproute jq moby-engine nftables polkit procps-ng systemd util-linux \
    && dnf clean all
