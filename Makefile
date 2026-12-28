VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BIN_DIR ?= $(HOME)/.local/bin
EXTENSIONS_DIR := $(HOME)/.local/share/gnome-shell/extensions
UUID := fresta@gabriellima2803.github.io

.PHONY: help build check lint test e2e e2e-firewalld fmt install uninstall

help:
	@echo "Targets disponíveis:"
	@echo "  make build      -> gera ./bin/fresta"
	@echo "  make install    -> instala o comando e a extensão para o seu usuário"
	@echo "  make uninstall  -> remove os dois (mantém a lista de confiança)"
	@echo "  make check      -> tudo que o CI roda sem root: lint e testes"
	@echo "  make e2e        -> prova o desvio do UFW com Docker real (pede sudo)"
	@echo "  make e2e-firewalld -> o mesmo com firewalld, num container isolado (pede Docker)"
	@echo "  make fmt        -> formata Go, JS e JSON"

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/fresta ./cmd/fresta

check: lint test

lint: node_modules
	golangci-lint run ./...
	npm run --silent lint

test:
	go test -race ./...
	npm test --silent

e2e: build
	CGO_ENABLED=0 go build -o bin/listener ./test/e2e/listener
	sudo test/e2e/bypass.sh

# --privileged porque há um Docker dentro do container. Sem rede: as regras valem
# só no namespace dele, e nada chega à máquina.
e2e-firewalld: build
	CGO_ENABLED=0 go build -o bin/listener ./test/e2e/listener
	docker build --quiet --tag fresta-e2e-firewalld --file test/e2e/firewalld.Dockerfile test/e2e
	docker run --rm --privileged --network none --volume /var/lib/docker \
		--volume "$(CURDIR)/bin:/lab:ro,z" --volume "$(CURDIR)/test/e2e:/e2e:ro,z" \
		fresta-e2e-firewalld bash /e2e/firewalld.sh

fmt: node_modules
	golangci-lint fmt ./...
	npm run --silent format

install: build
	install -Dm755 bin/fresta $(BIN_DIR)/fresta
	gnome-extensions pack extension --extra-source=lib --extra-source=ui --out-dir=bin --force
	gnome-extensions install --force bin/$(UUID).shell-extension.zip
	@echo "Instalado. Saia da sessão, entre de novo e rode: gnome-extensions enable $(UUID)"

uninstall:
	rm -rf $(EXTENSIONS_DIR)/$(UUID)
	rm -f $(BIN_DIR)/fresta

node_modules: package-lock.json
	npm ci --ignore-scripts
	@touch node_modules
