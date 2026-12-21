PKG     := github.com/deevnet/deevnet-provisioning-api
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILT   ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

IMAGE   ?= localhost/deevnet-api

# Where the Builder's nginx serves container images from (deevnet.builder
# artifacts role, nginx_artifacts_root). Same layout fetch_podman_images.yml
# writes for upstream images, so deevnet.mgmt pushes this one the same way.
ARTIFACTS_ROOT ?= /srv/deevnet-http
STAGE_DIR      := $(ARTIFACTS_ROOT)/container-images/deevnet-api
TARBALL        := deevnet-api-$(VERSION).tar

# The broker account writer is a HOST binary, not a container: it runs on the
# messaging VM beside a PostgreSQL bound to loopback, which is the whole point
# of CHG-0016's option C. So it is staged as a plain binary and the vernemq
# role copies it, rather than being loaded as an image.
WRITER          := deevnet-broker-account
WRITER_STAGE    := $(ARTIFACTS_ROOT)/binaries/$(WRITER)
WRITER_FILE     := $(WRITER)-$(VERSION)

# The log store's user writer (ADR-0027, CHG-0020). A second host binary, on a
# different VM from the broker's, staged the same way.
LOGWRITER       := deevnet-log-user
LOGWRITER_STAGE := $(ARTIFACTS_ROOT)/binaries/$(LOGWRITER)
LOGWRITER_FILE  := $(LOGWRITER)-$(VERSION)

# The take-home images (deevnet-image-factory) run tenant2backend, the backend's
# own tool (deevnet-kit until ADR-0045), and the log store's user writer. The
# image factory downloads them from the artifact server, so they are staged
# under the same binaries tree with the architecture in the name.
KIT      := tenant2backend
PI_ARCH  := arm64
PI_BIN   := bin/linux-$(PI_ARCH)

LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.Built=$(BUILT)

REDOCLY ?= npx --yes @redocly/cli@1.34.5

.PHONY: default help release test test-integration vet spec-lint site site-serve build build-writer build-log-writer build-pi image stage stage-writer stage-log-writer stage-pi stage-vm clean

default: help

help:
	@echo "Targets:"
	@echo "  release one step from merged work to the substrate running it (scripts/release.sh)"
	@echo "  test    go test ./..."
	@echo "  test-integration"
	@echo "          the same tests against throwaway PostgreSQL, PowerDNS, MinIO and Grafana containers"
	@echo "  vet     go vet ./..."
	@echo "  spec-lint"
	@echo "          lint api/openapi.yaml (needs node; 'make test' is what holds it to the code)"
	@echo "  site    build the documentation site into site/public"
	@echo "  site-serve"
	@echo "          serve the documentation site on localhost:1313"
	@echo "  build   static binary in bin/"
	@echo "  build-writer"
	@echo "          the broker account writer, a host binary for the messaging VM"
	@echo "  stage-writer"
	@echo "          build-writer, then install it under $(ARTIFACTS_ROOT)/binaries (sudo)"
	@echo "  build-log-writer"
	@echo "          the log store's user writer, a host binary for the observability store"
	@echo "  stage-log-writer"
	@echo "          build-log-writer, then install it under $(ARTIFACTS_ROOT)/binaries (sudo)"
	@echo "  build-pi"
	@echo "          tenant2backend and $(LOGWRITER) for the Pi image, linux/$(PI_ARCH)"
	@echo "  stage-pi"
	@echo "          build-pi, then install both under $(ARTIFACTS_ROOT)/binaries (sudo)"
	@echo "  stage-vm"
	@echo "          stage-pi for linux/amd64, for the image factory's take-home VM image"
	@echo "  image   podman build $(IMAGE):$(VERSION)"
	@echo "  stage   image, then save it under $(STAGE_DIR) (sudo)"
	@echo "  clean   remove bin/ and the built site"
	@echo ""
	@echo "VERSION=$(VERSION)"

test:
	go test ./...

# Throwaway backends on loopback, from the same images the substrate runs, so
# the store and backend tests exercise real software rather than fakes. The
# images come from the Builder's image store when they are not already loaded.
# Nothing here touches the site: the router and Proxmox tests stay skipped
# unless their DEEVNET_TEST_* variables are set by hand, and those only read.
IT_PREFIX    := deevnet-api-it
IT_IMAGES    := $(ARTIFACTS_ROOT)/container-images
IT_PG        := docker.io/library/postgres:17.11
IT_PDNS      := docker.io/powerdns/pdns-auth-49:4.9.17
IT_MINIO     := quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z
# Grafana needs HTTPS (the client will not skip verification) and the
# VictoriaLogs plugin, so a throwaway certificate and the mirrored plugin are
# put in a temporary directory and mounted.
IT_GRAFANA        := docker.io/grafana/grafana:13.2.2
IT_GRAFANA_PLUGIN := $(ARTIFACTS_ROOT)/grafana-plugins/victoriametrics-logs-datasource-v0.32.0.zip
IT_GRAFANA_DIR    := /tmp/$(IT_PREFIX)-grafana
# The log store, with the delete API on as the site runs it (CHG-0065).
IT_VL        := docker.io/victoriametrics/victoria-logs:v1.52.0

test-integration:
	@podman image exists $(IT_PG)    || podman load -q -i $(IT_IMAGES)/postgres/postgres-17.11.tar
	@podman image exists $(IT_PDNS)  || podman load -q -i $(IT_IMAGES)/pdns-auth/pdns-auth-4.9.17.tar
	@podman image exists $(IT_MINIO) || podman load -q -i $(IT_IMAGES)/minio/minio-RELEASE.2025-09-07T16-13-09Z.tar
	@podman image exists $(IT_GRAFANA) || podman load -q -i $(IT_IMAGES)/grafana/grafana-13.2.2.tar
	@podman image exists $(IT_VL) || podman load -q -i $(IT_IMAGES)/victoria-logs/victoria-logs-v1.52.0.tar
	@podman rm -f $(IT_PREFIX)-pg $(IT_PREFIX)-pdns $(IT_PREFIX)-minio $(IT_PREFIX)-grafana $(IT_PREFIX)-vl >/dev/null 2>&1 || true
	@rm -rf $(IT_GRAFANA_DIR) && mkdir -p $(IT_GRAFANA_DIR)/plugins $(IT_GRAFANA_DIR)/tls
	@unzip -q $(IT_GRAFANA_PLUGIN) -d $(IT_GRAFANA_DIR)/plugins
	@openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost \
	  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
	  -keyout $(IT_GRAFANA_DIR)/tls/key.pem -out $(IT_GRAFANA_DIR)/tls/cert.pem 2>/dev/null
	@chmod 644 $(IT_GRAFANA_DIR)/tls/key.pem
	podman run -d --name $(IT_PREFIX)-pg -p 127.0.0.1:25432:5432 \
	  -e POSTGRES_DB=it -e POSTGRES_USER=it -e POSTGRES_PASSWORD=it $(IT_PG) >/dev/null
	podman run -d --name $(IT_PREFIX)-pdns -p 127.0.0.1:28081:8081 $(IT_PDNS) \
	  --local-port=5353 --api=yes --api-key=it --webserver=yes \
	  --webserver-address=0.0.0.0 --webserver-allow-from=0.0.0.0/0 --dnsupdate=yes \
	  "--default-soa-content=dv02idn001v01.mobile.deevnet.net hostmaster.@ 0 10800 3600 604800 3600" >/dev/null
	podman run -d --name $(IT_PREFIX)-minio -p 127.0.0.1:29000:9000 \
	  -e MINIO_ROOT_USER=it-root -e MINIO_ROOT_PASSWORD=it-root-secret $(IT_MINIO) server /data >/dev/null
	podman run -d --name $(IT_PREFIX)-grafana -p 127.0.0.1:23000:3000 \
	  -v $(IT_GRAFANA_DIR)/plugins:/var/lib/grafana/plugins:ro,Z -v $(IT_GRAFANA_DIR)/tls:/tls:ro,Z \
	  -e GF_SERVER_PROTOCOL=https -e GF_SERVER_CERT_FILE=/tls/cert.pem -e GF_SERVER_CERT_KEY=/tls/key.pem \
	  -e GF_SECURITY_ADMIN_PASSWORD=it-admin-pw -e GF_PLUGINS_PREINSTALL_DISABLED=true \
	  -e GF_AUTH_ANONYMOUS_ENABLED=false -e GF_USERS_ALLOW_SIGN_UP=false -e GF_UNIFIED_ALERTING_ENABLED=false $(IT_GRAFANA) >/dev/null
	podman run -d --name $(IT_PREFIX)-vl -p 127.0.0.1:29428:9428 $(IT_VL) -delete.enable >/dev/null
	@for i in $$(seq 1 30); do podman exec $(IT_PREFIX)-pg pg_isready -U it -d it >/dev/null 2>&1 && break; sleep 1; done
	@for i in $$(seq 1 60); do curl -sf --cacert $(IT_GRAFANA_DIR)/tls/cert.pem https://127.0.0.1:23000/api/health >/dev/null && break; sleep 1; done
	@sleep 3
	DEEVNET_TEST_DATABASE_URL='postgres://it:it@127.0.0.1:25432/it?sslmode=disable' \
	DEEVNET_TEST_PDNS_URL=http://127.0.0.1:28081 DEEVNET_TEST_PDNS_KEY=it \
	DEEVNET_TEST_MINIO_ENDPOINT=127.0.0.1:29000 \
	DEEVNET_TEST_MINIO_ACCESS_KEY=it-root DEEVNET_TEST_MINIO_SECRET_KEY=it-root-secret \
	DEEVNET_TEST_GRAFANA_URL=https://127.0.0.1:23000 DEEVNET_TEST_GRAFANA_PASSWORD=it-admin-pw \
	DEEVNET_TEST_GRAFANA_CA=$(IT_GRAFANA_DIR)/tls/cert.pem \
	DEEVNET_TEST_VL_URL=http://127.0.0.1:29428 \
	go test -count=1 -p 1 ./... ; rc=$$?; \
	podman rm -f $(IT_PREFIX)-pg $(IT_PREFIX)-pdns $(IT_PREFIX)-minio $(IT_PREFIX)-grafana $(IT_PREFIX)-vl >/dev/null; \
	rm -rf $(IT_GRAFANA_DIR); exit $$rc

vet:
	go vet ./...

# api/openapi.yaml is written by hand. internal/server/openapi_test.go, which
# `make test` runs, fails when it and the code disagree on a route or a wire
# field; this checks that it is a well-formed OpenAPI document.
spec-lint:
	$(REDOCLY) lint api/openapi.yaml

# The documentation site (site/): Hugo renders the guides, and the reference
# page loads api/openapi.yaml into Redoc.
site:
	HUGO_PARAMS_VERSION=$(VERSION) hugo --source site --gc --minify

site-serve:
	HUGO_PARAMS_VERSION=$(VERSION) hugo server --source site --bind 0.0.0.0 --baseURL http://localhost:1313/deevnet-provisioning-api/

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/deevnet-api ./cmd/deevnet-api

# Static and CGO-free so it does not care what is installed on the messaging
# VM. It is invoked by sshd as a forced command, once per request, so startup
# cost matters more than anything it would gain from dynamic linking.
build-writer:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(WRITER) ./cmd/$(WRITER)

# Static for the same reasons, on the observability store rather than the
# messaging VM.
build-log-writer:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(LOGWRITER) ./cmd/$(LOGWRITER)

# Cross-compiled: the Pi image is built on the Builder, not on a Pi.
build-pi:
	@mkdir -p $(PI_BIN)
	for c in $(KIT) $(LOGWRITER); do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$(PI_ARCH) go build -trimpath -ldflags "$(LDFLAGS)" -o $(PI_BIN)/$$c ./cmd/$$c || exit 1; \
	done

# One step from merged work to the substrate running it: release notes and the
# deevnet.mgmt pin (as pull requests, waited on), tag, stage, deploy. Re-run it
# to resume after a stop. VERSION=X.Y.Z, DRY_RUN=1, UPGRADING_OK=1: see the script.
release:
	@scripts/release.sh

image:
	podman build \
	  --build-arg VERSION=$(VERSION) \
	  --build-arg COMMIT=$(COMMIT) \
	  --build-arg BUILT=$(BUILT) \
	  -t $(IMAGE):$(VERSION) \
	  -f Containerfile .

# A dirty tree is refused: a staged image has to be reproducible from a commit.
stage: image
	@case "$(VERSION)" in *-dirty|dev) echo "refusing to stage VERSION=$(VERSION); commit and tag first" >&2; exit 1;; esac
	@mkdir -p bin
	@# podman save refuses to write over an existing archive.
	rm -f bin/$(TARBALL)
	podman save -o bin/$(TARBALL) $(IMAGE):$(VERSION)
	sudo install -d -o nginx -g nginx -m 0755 $(STAGE_DIR)
	sudo install -o nginx -g nginx -m 0644 bin/$(TARBALL) $(STAGE_DIR)/$(TARBALL)
	sudo ln -sfn $(TARBALL) $(STAGE_DIR)/deevnet-api-latest.tar
	@echo "staged $(STAGE_DIR)/$(TARBALL)"

# Same refusal as stage, and for the same reason: what runs on a host has to be
# traceable to a commit.
stage-writer: build-writer
	@case "$(VERSION)" in *-dirty|dev) echo "refusing to stage VERSION=$(VERSION); commit and tag first" >&2; exit 1;; esac
	sudo install -d -o nginx -g nginx -m 0755 $(WRITER_STAGE)
	sudo install -o nginx -g nginx -m 0644 bin/$(WRITER) $(WRITER_STAGE)/$(WRITER_FILE)
	sudo ln -sfn $(WRITER_FILE) $(WRITER_STAGE)/$(WRITER)-latest
	@echo "staged $(WRITER_STAGE)/$(WRITER_FILE)"

stage-log-writer: build-log-writer
	@case "$(VERSION)" in *-dirty|dev) echo "refusing to stage VERSION=$(VERSION); commit and tag first" >&2; exit 1;; esac
	sudo install -d -o nginx -g nginx -m 0755 $(LOGWRITER_STAGE)
	sudo install -o nginx -g nginx -m 0644 bin/$(LOGWRITER) $(LOGWRITER_STAGE)/$(LOGWRITER_FILE)
	sudo ln -sfn $(LOGWRITER_FILE) $(LOGWRITER_STAGE)/$(LOGWRITER)-latest
	@echo "staged $(LOGWRITER_STAGE)/$(LOGWRITER_FILE)"

stage-pi: build-pi
	@case "$(VERSION)" in *-dirty|dev) echo "refusing to stage VERSION=$(VERSION); commit and tag first" >&2; exit 1;; esac
	for c in $(KIT) $(LOGWRITER); do \
	  d=$(ARTIFACTS_ROOT)/binaries/$$c; f=$$c-$(VERSION)-linux-$(PI_ARCH); \
	  sudo install -d -o nginx -g nginx -m 0755 $$d && \
	  sudo install -o nginx -g nginx -m 0644 $(PI_BIN)/$$c $$d/$$f && \
	  sudo ln -sfn $$f $$d/$$c-latest-linux-$(PI_ARCH) && \
	  echo "staged $$d/$$f" || exit 1; \
	done

# The take-home VM image (CHG-0074) carries the same two programs, for amd64.
stage-vm:
	$(MAKE) stage-pi PI_ARCH=amd64

clean:
	rm -rf bin site/public site/resources
