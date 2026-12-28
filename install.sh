#!/bin/sh
# Instala o Fresta para o usuário atual, sem root. Vem dentro do pacote da release.
set -eu

uuid=fresta@gabriellima2803.github.io
bin_dir="$HOME/.local/bin"

cd "$(dirname "$0")"
install -Dm755 fresta "$bin_dir/fresta"
echo "Comando instalado em $bin_dir/fresta"

if ! command -v gnome-extensions >/dev/null; then
  echo "GNOME não encontrado: a extensão ficou de fora, mas o comando funciona sozinho."
  exit 0
fi
gnome-extensions install --force "$uuid.shell-extension.zip"
echo "Extensão instalada. Saia da sessão, entre de novo e rode:"
echo "  gnome-extensions enable $uuid"
