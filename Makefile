VERSION ?= 0.1.0
IMG ?= accuknox/jit-agent:$(VERSION)
DEV_IMG ?= accuknox/jit-devgateway:$(VERSION)
CONTROLLER_GEN = go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.23.0

.PHONY: all generate fmt vet test build image dev-image lint-chart e2e

all: generate fmt vet test build

# Regenerate the deepcopy code and the CRD after changing api/.
generate:
	$(CONTROLLER_GEN) object crd paths=./api/... output:crd:dir=charts/jit-agent/files/crds

fmt:
	gofmt -l -w .

vet:
	go vet ./...

test:
	go test ./...

build:
	CGO_ENABLED=0 go build -ldflags "-X main.version=$(VERSION)" -o bin/jit-agent ./cmd/agent
	CGO_ENABLED=0 go build -o bin/devgateway ./cmd/devgateway

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMG) .

dev-image:
	docker build --build-arg CMD=devgateway -t $(DEV_IMG) .

lint-chart:
	helm lint charts/jit-agent --set platform.controlPlaneURL=https://x --set platform.gatewayURL=wss://x --set platform.tokenIssuer=x --set enrollment.token=x

# End-to-end test on a local kind cluster. Needs docker, kind, kubectl and helm.
e2e:
	hack/e2e-kind.sh
