NFPM ?= nfpm
ARCH ?= amd64
BINARIES := firewall404 firewall404d firewall404ctl firewall404-migrate firewall404-update
export ARCH NFPM

.PHONY: all build test packages tools FORCE
all: build

tools:
	GOBIN="$(CURDIR)/bin/tools" go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2

build:
	@case "$$ARCH" in amd64|arm64) ;; *) echo 'ARCH must be amd64 or arm64' >&2; exit 1;; esac
	mkdir -p bin
	$(MAKE) $(addprefix bin/,$(BINARIES))

FORCE:

bin/%: FORCE
	@version=$$(sh deploy/packaging/version.sh) && \
		CGO_ENABLED=0 GOOS=linux GOARCH="$$ARCH" go build -trimpath -buildvcs=false \
		-ldflags "-X firewall404/internal/identity.buildVersion=$$version" -o $@ ./cmd/$*

test:
	sh deploy/packaging/version.sh
	go mod tidy -diff
	go mod verify
	bash -o pipefail -c 'go run ./deploy/packaging/notices -wireguard | cmp - docs/wireguard-notices.txt'
	bash -o pipefail -c 'go test -v -count=1 ./... | bash test/scripts/require-pass.sh TestSecurity TestFactorReplay TestLimitsAndExpiry TestOrigins TestTransaction TestAtomicAndProtected TestTimeoutAndLateConfirmation TestScheduleAndRestart TestSetupExposure TestPanelExposure TestRequiredNotices'
	go vet ./...
	CGO_ENABLED=0 GOOS=linux GOARCH="$$ARCH" go vet ./...
	bash -n deploy/activate.sh
	bash -n deploy/modules.sh
	bash test/packaging/activation.sh
	bash -n deploy/safe.sh
	bash -n install.sh
	bash -n uninstall.sh
	@for f in deploy/packaging/*.sh; do sh -n "$$f" || exit 1; done
	go run ./cmd/firewall404-migrate -plan | grep -q '/var/lib/firewall404/firewall404.db'
	bash install.sh --help >/dev/null
	bash uninstall.sh --help >/dev/null

packages: build
	go mod verify
	go run ./deploy/packaging/notices $(addprefix bin/,$(BINARIES)) > bin/THIRD-PARTY-NOTICES.txt
	sh deploy/packaging/package.sh
