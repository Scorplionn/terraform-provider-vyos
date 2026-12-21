# The checks CI runs (.github/workflows/ci.yml), with no target, in one
# command.
.PHONY: all
all:
	golangci-lint fmt --diff ./...
	golangci-lint run ./...
	go vet -tags e2e ./...
	go test -count=1 -race ./...

.PHONY: test
test:
	go test -count=1 -race ./...

# e2e applies a configuration through a real OpenTofu CLI, in this process,
# against a fake router in the same process. A binary named by
# TF_ACC_TERRAFORM_PATH is used as is, a tofu from PATH is next, and only
# when neither is there, the OpenTofu release named by E2E_TOFU_VERSION is
# downloaded for this platform into .tofu/ and cached there across runs.
# Without OpenTofu the test skips.
E2E_TOFU_VERSION ?= 1.12.14
PATH_TOFU := $(shell command -v tofu 2>/dev/null)
TOFU := .tofu/$(E2E_TOFU_VERSION)/$(shell go env GOOS)_$(shell go env GOARCH)/tofu
E2E_TOFU := $(if $(TF_ACC_TERRAFORM_PATH),$(TF_ACC_TERRAFORM_PATH),$(if $(PATH_TOFU),$(PATH_TOFU),$(TOFU)))

$(TOFU):
	mkdir -p $(@D)
	curl -sfL -o $(@D)/tofu.zip "https://github.com/opentofu/opentofu/releases/download/v$(E2E_TOFU_VERSION)/tofu_$(E2E_TOFU_VERSION)_$(shell go env GOOS)_$(shell go env GOARCH).zip"
	unzip -oq $(@D)/tofu.zip tofu -d $(@D)

.PHONY: e2e
# The variable is exported for this target alone. The download is a
# prerequisite only when the downloaded binary is the one the test will
# use: a binary named by hand or found in PATH must not trigger it.
e2e: export TF_ACC_TERRAFORM_PATH ?= $(abspath $(E2E_TOFU))
e2e: $(if $(filter $(abspath $(TOFU)),$(abspath $(E2E_TOFU))),$(TOFU))
	go test -tags e2e -count=1 -timeout 30m -v ./test/e2e

# The schema sections of docs/ are generated with tfplugindocs (a Go tool,
# see go.mod) from templates/ and the provider's schema: the text around
# the schema is hand-written, the schema itself is not. tfplugindocs
# downloads a Terraform CLI to talk to the provider through, so this needs
# the network. CI refuses a commit where the docs have drifted.
.PHONY: docs
docs:
	go tool tfplugindocs generate --provider-name vyos
