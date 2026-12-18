.PHONY: score score-update score-mutation-check build clean vet vet-host fmt run install-config install check-go-version pr-checklist integration-branch test-compile-all-platforms promote-changelog changelog-preview

# Default target
all: check-go-version fmt vet build

# Help target
help:
	@echo "Available targets:"
	@echo ""
	@echo "🏗️  Build:"
	@echo "  build              - Build ferret-scan binary (includes CLI and web modes)"
	@echo "  build-windows      - Build for Windows (amd64)"
	@echo "  build-windows-arm64 - Build for Windows (arm64)"
	@echo "  build-all-platforms - Build for all supported platforms"
	@echo "  container-build    - Build container image (Docker/Finch)"
	@echo "  check-go-version   - Check Go version consistency"
	@echo "  sync-go-version    - Sync Go version across all files"
	@echo "  release-snapshot   - Build snapshot release with GoReleaser"
	@echo "  release-test       - Test GoReleaser configuration"
	@echo "  version-status     - Show current version and next version"
	@echo "  version-next       - Show next version number"
	@echo "  version-bump       - Create next version tag locally"
	@echo "  version-release    - Create and push next version (triggers release)"
	@echo ""
	@echo "📦 Install (requires sudo):"
	@echo "  sudo make install-system  - Full system install with pre-commit support"
	@echo "  sudo make install         - Basic system install (binary only)"
	@echo "  make install-config       - Install config files only (no sudo needed)"
	@echo "  make uninstall            - Remove system installation"
	@echo ""
	@echo "🚀 Team Setup:"
	@echo "  setup-team         - Complete team setup (config + pre-commit + GitHub Actions)"
	@echo "  setup-developer    - Developer setup (for team members)"
	@echo "  setup-precommit    - Install pre-commit hooks only"
	@echo ""
	@echo "🧪 Testing:"
	@echo "  test               - Run all tests"
	@echo "  test-compile-all-platforms - Cross-compile test binaries for every platform"
	@echo "  test-ci            - Run CI-equivalent tests (race detector, no cache)"
	@echo "  coverage-report    - Statement coverage incl. the CLI the cmd tests run; lists functions at 0%"
	@echo "  test-windows       - Run Windows-specific tests"
	@echo "  test-cross-platform - Run cross-platform compatibility tests"
	@echo "  test-precommit     - Test pre-commit integration"
	@echo "  test-suppressions  - Test suppression functionality"
	@echo "  test-git-commit    - Test real git commit blocking"
	@echo "  test-cleanup       - Test cleanup functionality"
	@echo "  container-test     - Test container health"
	@echo "  pr-checklist       - Pre-PR audit: prints RAN/N-A/NEEDS-MANUAL per TEST_PLAN dimension"
	@echo "  integration-branch - Merge ALL open PRs and test the union (catches cross-PR breakage)"
	@echo ""
	@echo "🔧 Development:"
	@echo "  clean              - Clean build artifacts"
	@echo "  clean-all          - Clean all development artifacts"
	@echo "  clean-precommit    - Remove pre-commit hooks from current project"
	@echo "  clean-everything   - Complete cleanup (build + system + hooks)"
	@echo "  uninstall          - Remove system-wide installation"
	@echo "  fmt                - Format code"

	@echo "  vet                - Run go vet for darwin, linux and windows (compile-only)"
	@echo "  vet-host           - Run go vet for this platform only (fast inner loop)"
	@echo ""
	@echo "🐳 Container:"
	@echo "  container-run      - Run container"
	@echo ""


# Build the application
build:
	@echo "Building..."
	@VERSION=$$(git describe --tags --exact-match 2>/dev/null || git describe --tags 2>/dev/null || echo "0.0.0-development"); \
	go build -ldflags="-s -w -X 'github.com/awslabs/ferret-scan/v2/internal/version.Version=$$VERSION' -X 'github.com/awslabs/ferret-scan/v2/internal/version.GitCommit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)' -X 'github.com/awslabs/ferret-scan/v2/internal/version.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)'" -o bin/ferret-scan ./cmd

# Build for Windows (amd64)
build-windows:
	@echo "Building for Windows (amd64)..."
	@VERSION=$$(git describe --tags --exact-match 2>/dev/null || git describe --tags 2>/dev/null || echo "0.0.0-development"); \
	GOOS=windows GOARCH=amd64 go build -ldflags="-s -w -X 'github.com/awslabs/ferret-scan/v2/internal/version.Version=$$VERSION' -X 'github.com/awslabs/ferret-scan/v2/internal/version.GitCommit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)' -X 'github.com/awslabs/ferret-scan/v2/internal/version.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)'" -o bin/ferret-scan-win-amd64.exe ./cmd

# Build for Windows (arm64)
build-windows-arm64:
	@echo "Building for Windows (arm64)..."
	@VERSION=$$(git describe --tags --exact-match 2>/dev/null || git describe --tags 2>/dev/null || echo "0.0.0-development"); \
	GOOS=windows GOARCH=arm64 go build -ldflags="-s -w -X 'github.com/awslabs/ferret-scan/v2/internal/version.Version=$$VERSION' -X 'github.com/awslabs/ferret-scan/v2/internal/version.GitCommit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)' -X 'github.com/awslabs/ferret-scan/v2/internal/version.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)'" -o bin/ferret-scan-win-arm64.exe ./cmd

# Build for all platforms
build-all-platforms:
	@echo "Building for all platforms..."
	@VERSION=$$(git describe --tags --exact-match 2>/dev/null || git describe --tags 2>/dev/null || echo "0.0.0-development"); \
	echo "Building for current platform..." && make build && \
	echo "Building for Linux (amd64)..." && GOOS=linux GOARCH=amd64 go build -ldflags="-s -w -X 'github.com/awslabs/ferret-scan/v2/internal/version.Version=$$VERSION' -X 'github.com/awslabs/ferret-scan/v2/internal/version.GitCommit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)' -X 'github.com/awslabs/ferret-scan/v2/internal/version.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)'" -o bin/ferret-scan-linux-amd64 ./cmd && \
	echo "Building for Linux (arm64)..." && GOOS=linux GOARCH=arm64 go build -ldflags="-s -w -X 'github.com/awslabs/ferret-scan/v2/internal/version.Version=$$VERSION' -X 'github.com/awslabs/ferret-scan/v2/internal/version.GitCommit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)' -X 'github.com/awslabs/ferret-scan/v2/internal/version.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)'" -o bin/ferret-scan-linux-arm64 ./cmd && \
	echo "Building for macOS (amd64)..." && GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w -X 'github.com/awslabs/ferret-scan/v2/internal/version.Version=$$VERSION' -X 'github.com/awslabs/ferret-scan/v2/internal/version.GitCommit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)' -X 'github.com/awslabs/ferret-scan/v2/internal/version.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)'" -o bin/ferret-scan-darwin-amd64 ./cmd && \
	echo "Building for macOS (arm64)..." && GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w -X 'github.com/awslabs/ferret-scan/v2/internal/version.Version=$$VERSION' -X 'github.com/awslabs/ferret-scan/v2/internal/version.GitCommit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)' -X 'github.com/awslabs/ferret-scan/v2/internal/version.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)'" -o bin/ferret-scan-darwin-arm64 ./cmd
	@make build-windows
	@make build-windows-arm64
	@echo "✓ All platform binaries built in bin/ directory"

# Note: Web UI functionality is now integrated into the main ferret-scan binary
# Use: ferret-scan --web to start web server mode

# Build with version information (used by semantic-release)
build-release:
	@echo "Building release version $(VERSION)..."
	@go build -ldflags="-s -w -X 'github.com/awslabs/ferret-scan/v2/internal/version.Version=$(VERSION)' -X 'github.com/awslabs/ferret-scan/v2/internal/version.GitCommit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)' -X 'github.com/awslabs/ferret-scan/v2/internal/version.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)'" -o bin/ferret-scan ./cmd

# Note: Web UI release functionality is now integrated into build-release target
# The single ferret-scan binary includes both CLI and web modes

# Install the application system-wide (basic)
install: build
	@echo "Installing ferret-scan..."
	@if cp bin/ferret-scan /usr/local/bin/ferret-scan 2>/dev/null; then \
		chmod +x /usr/local/bin/ferret-scan; \
		echo "✓ ferret-scan installed to /usr/local/bin/ferret-scan"; \
	else \
		echo "❌ Permission denied. System installation requires administrator privileges."; \
		echo ""; \
		echo "💡 Try one of these options:"; \
		echo "   sudo make install          # Install with sudo"; \
		echo "   sudo make install-system   # Full system install with pre-commit"; \
		echo "   make build                 # Build only (use ./bin/ferret-scan)"; \
		echo ""; \
		exit 1; \
	fi

# Full system installation with configuration and pre-commit integration
install-system: build
	@echo "Running full system installation..."
	@chmod +x scripts/install-system.sh
	@if ./scripts/install-system.sh source 2>/dev/null; then \
		echo "✓ Full system installation complete"; \
	else \
		echo "❌ Permission denied. System installation requires administrator privileges."; \
		echo ""; \
		echo "💡 Try:"; \
		echo "   sudo make install-system   # Full system install with pre-commit"; \
		echo ""; \
		echo "This will install:"; \
		echo "   • ferret-scan binary to /usr/local/bin/"; \
		echo "   • Configuration files to ~/.ferret-scan/"; \
		echo ""; \
		exit 1; \
	fi

# Install configuration files only
install-config:
	@echo "Installing configuration files..."
	@mkdir -p ~/.ferret-scan
	@if [ -f "examples/ferret.yaml" ]; then \
		cp examples/ferret.yaml ~/.ferret-scan/config.yaml; \
		cp examples/ferret.yaml ~/.ferret-scan/ferret.example.yaml; \
		echo "✓ Default config installed from examples/ferret.yaml"; \
	elif [ -f "config.yaml" ]; then \
		cp config.yaml ~/.ferret-scan/config.yaml; \
		echo "✓ Basic config installed from config.yaml"; \
	else \
		echo "⚠️  No configuration files found"; \
	fi
	@echo "✓ Configuration files installed to ~/.ferret-scan/"

# Clean build artifacts
clean:
	@echo "Cleaning..."
	@rm -rf bin/
	@go clean

# Uninstall system-wide installation
uninstall:
	@echo "🗑️  Uninstalling ferret-scan system-wide installation..."
	@if [ -f "scripts/install-system.sh" ]; then \
		chmod +x scripts/install-system.sh; \
		sudo scripts/install-system.sh uninstall; \
	else \
		echo "❌ install-system.sh not found. Manual uninstall:"; \
		echo "   sudo rm -f /usr/local/bin/ferret-scan"; \
		echo "   sudo rm -f /usr/local/bin/ferret-scan-precommit   # legacy wrapper, only if an older install left one"; \
		echo "   rm -rf ~/.ferret-scan"; \
	fi

# Clean all local development artifacts
clean-all: clean
	@echo "🧹 Cleaning all development artifacts..."
	@rm -rf coverage.out coverage.html
	@rm -rf dist/
	@rm -rf .goreleaser/
	@go clean -testcache
	@go clean -modcache 2>/dev/null || true
	@echo "✓ All development artifacts cleaned"

# Remove pre-commit hooks from current project
clean-precommit:
	@echo "🔗 Removing pre-commit hooks from current project..."
	@if command -v pre-commit >/dev/null 2>&1; then \
		pre-commit uninstall 2>/dev/null || echo "No pre-commit hooks to remove"; \
	fi
	@rm -f .git/hooks/pre-commit
	@echo "✓ Pre-commit hooks removed from current project"

# Complete cleanup (build artifacts + system installation + project hooks)
clean-everything: clean-all clean-precommit uninstall
	@echo ""
	@echo "🎯 Complete cleanup performed:"
	@echo "   ✓ Build artifacts removed"
	@echo "   ✓ System installation removed"
	@echo "   ✓ Pre-commit hooks removed"
	@echo ""
	@echo "💡 Manual cleanup (if needed):"
	@echo "   • Remove .ferret-scan.yaml from projects"
	@echo "   • Remove .ferret-scan-suppressions.yaml from projects"
	@echo "   • Check other projects for pre-commit integration"



# Run go vet for every supported platform, not just this one.
#
# `go vet` type-checks TEST files as well as production code, and it is the only cheap
# local gate that does: `GOOS=windows go build ./...` skips _test.go entirely and passes
# happily while the Windows CI job fails to compile. That is not hypothetical — a test
# calling syscall.Mkfifo (absent on Windows) behind a `runtime.GOOS == "windows"` skip
# broke windows-latest after `GOOS=windows go build` reported clean locally. A runtime
# skip cannot save a symbol the compiler must still resolve; only a build tag can, and
# only cross-platform vet catches the mistake.
#
# Compile-only, so it is seconds rather than a full test matrix. Failures print the
# offending platform's output rather than being swallowed.
GOOS_TARGETS ?= darwin linux windows

vet:
	@echo "Vetting (GOOS: $(GOOS_TARGETS))..."
	@rc=0; \
	for goos in $(GOOS_TARGETS); do \
		printf '  %-8s ' "$$goos"; \
		if out=$$(GOOS=$$goos go vet ./... 2>&1); then \
			echo "ok"; \
		else \
			echo "FAILED"; \
			echo "$$out" | sed 's/^/    /'; \
			rc=1; \
		fi; \
	done; \
	exit $$rc

# Host-only vet, for a fast inner loop. `make vet` is the gate.
vet-host:
	@echo "Vetting (host only)..."
	@go vet ./...

# Format code
fmt:
	@echo "Formatting..."
	@go fmt ./...

# Pre-PR self-audit: run every TEST_PLAN dimension and print an explicit
# RAN / N-A / NEEDS-MANUAL line for each, so a skipped dimension is visible
# instead of silently absent. Paste the output in the pull request.
#
# Not a CI gate — CI already runs the suite. The value is that it enumerates the
# dimensions a reviewer cannot otherwise tell were considered, particularly the
# redaction and suppression sinks.
pr-checklist:
	@./scripts/pr-checklist.sh $(BASE)

# Merge every open PR into one branch and run the gates on the UNION.
#
# Each PR is tested against main in isolation, so two PRs can both be green,
# merge with no textual conflict, and still turn the suite red together. GitHub
# reports "no conflicts" for both, because it only knows about text. This is the
# only check that looks at the combined result.
#
# PAIRWISE=1 also builds the conflict matrix, which localizes a conflict to a
# pair instead of blaming whichever branch merged second.
integration-branch:
	@./scripts/integration-branch.sh $(if $(PAIRWISE),--pairwise,) $(if $(NO_TEST),--no-test,)

# Run the application
run: build
	@echo "Running..."
	@./bin/ferret-scan

# Legacy target - use install-config above
install-config-legacy:
	@echo "Installing configuration file..."
	@./scripts/create-config.sh

# Build all examples
build-examples:
	@echo "Building all examples..."
	@cd examples && make build-all

# Clean example binaries
clean-examples:
	@echo "Cleaning example binaries..."
	@cd examples && make clean-examples

# Setup pre-commit hooks
setup-precommit:
	@echo "Setting up pre-commit hooks..."
	@if command -v pre-commit >/dev/null 2>&1; then \
		pre-commit install; \
		echo "✓ Pre-commit hooks installed"; \
	else \
		echo "✗ pre-commit not found. Install with: pip install pre-commit"; \
	fi

# Complete team setup - configuration + pre-commit + GitHub Actions
setup-team:
	@echo "🚀 Setting up Ferret Scan for your team..."
	@echo "This will configure:"
	@echo "  • Team configuration (.ferret-scan.yaml)"
	@echo "  • Pre-commit hooks (.pre-commit-config.yaml)"
	@echo "  • GitHub Actions workflow"
	@echo ""
	@./scripts/setup-team-config.sh
	@echo ""
	@./scripts/setup-pre-commit.sh
	@echo ""
	@if [ ! -d ".github/workflows" ]; then mkdir -p .github/workflows; fi
	@if [ ! -f ".github/workflows/ferret-scan.yml" ]; then \
		cp .github/workflows/ferret-scan.yml .github/workflows/ 2>/dev/null || \
		echo "⚠️  GitHub Actions workflow not found. Copy manually from examples."; \
	else \
		echo "✓ GitHub Actions workflow already exists"; \
	fi
	@# The workflow runs scripts/self-scan.sh with .ferret-scan/selfscan.yaml and the ledger that profile
	@# names (#927); a copy of the workflow alone exits 2 on its first run. Existing files are kept.
	@mkdir -p scripts .ferret-scan
	@if [ ! -f "scripts/self-scan.sh" ]; then cp scripts/self-scan.sh scripts/ 2>/dev/null || echo "⚠️  scripts/self-scan.sh not found; the workflow needs it."; fi
	@if [ ! -f ".ferret-scan/selfscan.yaml" ]; then cp .ferret-scan/selfscan.yaml .ferret-scan/ 2>/dev/null || echo "⚠️  .ferret-scan/selfscan.yaml not found; the workflow needs a profile."; fi
	@echo "   Edit .ferret-scan/selfscan.yaml (excludes, suppressions.file) for this repository and create"
	@echo "   the ledger it names (scripts/self-scan.sh --regenerate <file>); see docs/testing/SELF_SCAN.md."
	@echo ""
	@echo "🎉 Team setup complete!"
	@echo ""
	@echo "📋 Next steps:"
	@echo "  1. Review and commit the configuration files:"
	@echo "     git add .ferret-scan.yaml .pre-commit-config.yaml .github/workflows/ferret-scan.yml scripts/self-scan.sh .ferret-scan/selfscan.yaml"
	@echo "     git commit -m 'Add Ferret Scan team security configuration'"
	@echo ""
	@echo "  2. Team members should run: make setup-developer"
	@echo ""
	@echo "  3. Test with a commit containing: 4111-1111-1111-1111"

# Developer setup - for team members joining the project
setup-developer:
	@echo "👨‍💻 Setting up Ferret Scan for development..."
	@if command -v pre-commit >/dev/null 2>&1; then \
		echo "✓ pre-commit found"; \
	else \
		echo "❌ pre-commit not found. Install with:"; \
		echo "   pip install pre-commit"; \
		echo "   # or: brew install pre-commit"; \
		exit 1; \
	fi
	@if [ ! -f "./bin/ferret-scan" ]; then \
		echo "📦 Building ferret-scan..."; \
		make build; \
	else \
		echo "✓ ferret-scan binary found"; \
	fi
	@echo "🔧 Installing pre-commit hooks..."
	@pre-commit install
	@echo "✅ Developer setup complete!"
	@echo ""
	@echo "🧪 Testing setup..."
	@echo "Test credit card: 4111-1111-1111-1111" > .ferret-test.txt
	@if ./bin/ferret-scan --config config.yaml --file .ferret-test.txt --confidence high --quiet >/dev/null 2>&1; then \
		echo "✅ Ferret Scan is working correctly"; \
	else \
		echo "❌ Ferret Scan test failed"; \
	fi
	@rm -f .ferret-test.txt
	@echo ""
	@echo "🚀 Ready to go! Your commits will now be automatically scanned."
	@echo "   To bypass a scan: git commit --no-verify"

# Test pre-commit integration
test-precommit:
	@echo "🧪 Testing pre-commit integration..."
	@if [ ! -f "./bin/ferret-scan" ]; then \
		echo "📦 Building ferret-scan first..."; \
		make build; \
	fi
	@echo ""
	@echo "Creating test files with sensitive data..."
	@echo "# Test file with sensitive data" > test-sensitive.txt
	@echo "Credit card: 4111-1111-1111-1111" >> test-sensitive.txt
	@echo "SSN: 123-45-6789" >> test-sensitive.txt
	@echo "API Key: sk_test_1234567890abcdef" >> test-sensitive.txt
	@echo ""
	@echo "🔍 Testing direct scan..."
	@./bin/ferret-scan --config config.yaml --file test-sensitive.txt --confidence high,medium --no-color
	@echo ""
	@echo "🔗 Testing pre-commit mode..."
	@./bin/ferret-scan --config config.yaml --pre-commit-mode --confidence high,medium test-sensitive.txt || echo "✅ Pre-commit mode test completed"
	@echo ""
	@echo "💡 To wire this into a repo, add ferret-scan --pre-commit-mode to"
	@echo "   .pre-commit-config.yaml — see docs/PRE_COMMIT_INTEGRATION.md"
	@echo ""
	@echo "🧹 Cleaning up test files..."
	@rm -f test-sensitive.txt
	@echo ""
	@echo "✅ Pre-commit test completed!"
	@echo "   If you saw sensitive data detected above, the integration is working."

# Test suppression functionality
test-suppressions:
	@echo "🧪 Testing suppression functionality..."
	@if [ ! -f "./bin/ferret-scan" ]; then \
		echo "📦 Building ferret-scan first..."; \
		make build; \
	fi
	@echo ""
	@echo "Creating test file with sensitive data..."
	@echo "# Test file with known false positives" > test-suppressions.txt
	@echo "Email: user@example.com" >> test-suppressions.txt
	@echo "Test card: 4111-1111-1111-1111" >> test-suppressions.txt
	@echo ""
	@echo "🔍 Initial scan (should find 2 findings)..."
	@./bin/ferret-scan --config config.yaml --file test-suppressions.txt --confidence high,medium --no-color
	@echo ""
	@echo "📝 Generating suppressions..."
	@./bin/ferret-scan --config config.yaml --file test-suppressions.txt --generate-suppressions --quiet
	@echo ""
	@echo "📋 Suppression file contents:"
	@if [ -f ".ferret-scan-suppressions.yaml" ]; then \
		head -20 .ferret-scan-suppressions.yaml; \
	else \
		echo "❌ Suppression file not created"; \
	fi
	@echo ""
	@echo "🔧 Enabling suppressions (setting enabled: true)..."
	@if [ -f ".ferret-scan-suppressions.yaml" ]; then \
		sed -i.bak 's/enabled: false/enabled: true/g' .ferret-scan-suppressions.yaml; \
		echo "✅ Suppressions enabled"; \
	fi
	@echo ""
	@echo "🔍 Scan with suppressions (should show suppressed findings)..."
	@./bin/ferret-scan --config config.yaml --file test-suppressions.txt --show-suppressed --no-color
	@echo ""
	@echo "🔗 Testing pre-commit mode with suppressions..."
	@./bin/ferret-scan --config config.yaml --pre-commit-mode --confidence high,medium --show-suppressed --verbose test-suppressions.txt || echo "✅ Pre-commit suppression test completed"
	@echo ""
	@echo "🧹 Cleaning up..."
	@rm -f test-suppressions.txt .ferret-scan-suppressions.yaml .ferret-scan-suppressions.yaml.bak
	@echo ""
	@echo "✅ Suppression test completed!"

# Test real git commit (requires git repository)
test-git-commit:
	@echo "🧪 Testing real git commit with sensitive data..."
	@if ! git rev-parse --git-dir >/dev/null 2>&1; then \
		echo "❌ Not in a git repository. Initialize with: git init"; \
		exit 1; \
	fi
	@if [ ! -f "./bin/ferret-scan" ]; then \
		echo "📦 Building ferret-scan first..."; \
		make build; \
	fi
	@echo ""
	@echo "Creating test file with sensitive data..."
	@echo "# Test commit - should be blocked" > test-commit.txt
	@echo "Credit card for testing: 4111-1111-1111-1111" >> test-commit.txt
	@echo "API key: sk_test_abcdef123456" >> test-commit.txt
	@echo ""
	@echo "Staging file..."
	@git add test-commit.txt
	@echo ""
	@echo "🚫 Attempting commit (should be blocked by pre-commit hook)..."
	@if git commit -m "Test commit with sensitive data" 2>&1; then \
		echo "⚠️  WARNING: Commit was NOT blocked! Check your pre-commit configuration."; \
		git reset --soft HEAD~1; \
	else \
		echo "✅ SUCCESS: Commit was correctly blocked by pre-commit hook!"; \
	fi
	@echo ""
	@echo "🧹 Cleaning up..."
	@git reset HEAD test-commit.txt 2>/dev/null || true
	@rm -f test-commit.txt
	@echo ""
	@echo "💡 To bypass the hook for testing: git commit --no-verify"

# Manual pre-commit hook (without pre-commit framework)
install-git-hook:
	@echo "Installing Git pre-commit hook..."
	@cp scripts/pre-commit-ferret.sh .git/hooks/pre-commit
	@chmod +x .git/hooks/pre-commit
	@echo "✓ Git pre-commit hook installed"

# Direct pre-commit setup (recommended)
setup-direct-precommit:
	@echo "Setting up direct pre-commit integration..."
	@if command -v pre-commit >/dev/null 2>&1; then \
		pre-commit install; \
		echo "✓ Direct pre-commit hooks ready for installation"; \
		echo "ℹ️  Configure using examples in docs/PRE_COMMIT_INTEGRATION.md"; \
	else \
		echo "✗ pre-commit not found. Install with: pip install pre-commit"; \
	fi

# Testing targets
test: test-unit test-integration
	@echo "✓ All tests completed"

# Cross-compile the TEST binaries for every supported platform without running them.
#
# A test can only be EXECUTED on its own platform, but it must COMPILE on all of them or
# the CI job for that platform fails before a single assertion runs. `go vet` already
# type-checks test files (see the vet target), and this goes one step further by building
# the actual test binaries, which also catches link-level problems vet does not see —
# a missing platform-specific symbol behind a build tag, for instance.
#
# `go test -c -o /dev/null` compiles and discards. Packages with no test files are
# skipped by `go list` rather than reported as failures.
test-compile-all-platforms:
	@echo "Compiling test binaries (GOOS: $(GOOS_TARGETS))..."
	@rc=0; \
	for goos in $(GOOS_TARGETS); do \
		printf '  %-8s ' "$$goos"; \
		failed=""; \
		for pkg in $$(GOOS=$$goos go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./... 2>/dev/null); do \
			if ! out=$$(GOOS=$$goos go test -c -o /dev/null "$$pkg" 2>&1); then \
				failed="$$failed$$out\n"; \
			fi; \
		done; \
		if [ -z "$$failed" ]; then \
			echo "ok"; \
		else \
			echo "FAILED"; \
			printf "$$failed" | sed 's/^/    /'; \
			rc=1; \
		fi; \
	done; \
	exit $$rc

# Score detection QUALITY across all four layers, then ratchet against
# internal/scorecorpus/testdata/baseline.json.
#
# This is NOT `make test`. The golden corpus asserts output BYTES did not change and
# explicitly does not claim any detection is correct (goldencorpus/corpus.go:10).
# `make score` asserts detections are RIGHT, and splits the answer per layer because
# the product has four independent failure surfaces: the validator, redaction,
# suppression, and the executable itself. A regression in any one of them can leave
# the other three looking perfect.
score:
	@SCORE_REPORT=1 GOFLAGS=-mod=mod go test -count=1 -v \
		-run 'TestScoreCorpus|TestContainerResidue|TestExecutable|TestCorpusRunsInReasonableTime' \
		./internal/scorecorpus/ 2>&1 | grep -vE '^(=== RUN|=== PAUSE|=== CONT)'

# Re-lock the baseline after an INTENTIONAL, explained change. An improvement does
# not fail the build, so this is a deliberate step: run it to bank a win, and say
# what moved and why in the PR body.
score-update:
	@UPDATE_SCORE_BASELINE=1 GOFLAGS=-mod=mod go test -count=1 \
		-run TestScoreCorpus ./internal/scorecorpus/
	@git --no-pager diff --stat internal/scorecorpus/testdata/baseline.json
	@echo "baseline rewritten -- state the delta and its cause in the PR body"

# Prove the gate is not vacuous: apply a real regression to the product and confirm
# `make score` goes red. A gate nobody has seen fail is a gate nobody should trust.
score-mutation-check:
	@bash scripts/score-mutation-check.sh

test-unit:
	@echo "Running unit tests..."
	@go test -v ./internal/...

test-integration:
	@echo "Running integration tests..."
	@if [ -z "$$(go list ./tests/integration/... 2>/dev/null)" ]; then \
		echo "  (no integration tests match current GOOS=$$(go env GOOS) — skipping)"; \
	else \
		FERRET_TEST_MODE=true go test -v ./tests/integration/...; \
	fi

# Windows-specific testing targets
test-windows:
	@echo "Running Windows-specific tests..."
	@echo "Testing Windows build..."
	@make build-windows
	@echo "✓ Windows build successful"
	@echo "Running Windows platform tests (compile-only)..."
	@GOOS=windows go test -c ./internal/platform/... >/dev/null 2>&1 && echo "✓ Windows platform tests compile successfully" || echo "❌ Windows platform tests compilation failed"
	@echo "Running Windows path tests (compile-only)..."
	@GOOS=windows go test -c ./internal/paths/... >/dev/null 2>&1 && echo "✓ Windows path tests compile successfully" || echo "❌ Windows path tests compilation failed"
	@echo "Running cross-platform tests with Windows environment simulation..."
	@FERRET_TEST_PLATFORM=windows go test -v ./internal/platform/platform_test.go ./internal/platform/platform.go ./internal/platform/windows.go -run TestPlatformDetection 2>/dev/null || echo "Platform detection tests completed"
	@echo "✓ Windows-specific tests completed"

test-cross-platform:
	@echo "Running cross-platform compatibility tests..."
	@echo "Testing all platform builds..."
	@make build-all-platforms
	@echo "✓ All platform builds successful"
	@echo "Running platform abstraction tests..."
	@go test -v ./internal/platform/...
	@echo "Running path handling tests..."
	@go test -v ./internal/paths/...
	@echo "✓ Cross-platform compatibility tests completed"

test-coverage:
	@echo "Running tests with coverage..."
	@go test -coverprofile=coverage.out ./internal/... ./tests/integration/...
	@go tool cover -html=coverage.out -o coverage.html
	@echo "✓ Coverage report generated: coverage.html"

# Statement coverage of the module, counting what the CLI binary executes in the child processes the
# cmd tests start, and the functions at 0% (#1092). `go test -cover` alone never sees a
# child process. Under coverage, cmd/shared_cli_build_test.go builds that binary with -cover and has
# every run of it write its counters into the test binary's -test.gocoverdir; this target names one
# such directory for every test binary and merges it with `go tool covdata textfmt`. The data, the
# merged profile (coverage.out), the per-function list (func.txt) and the test log go to COVERAGE_DIR.
# A test failure still prints the coverage, then fails the target.
.PHONY: coverage-report
COVERAGE_DIR ?= $(CURDIR)/coverage.report
COVERAGE_PKGS ?= ./...
coverage-report:
	@mkdir -p "$(COVERAGE_DIR)/covdata"
	@rm -f "$(COVERAGE_DIR)"/covdata/covmeta.* "$(COVERAGE_DIR)"/covdata/covcounters.*
	@echo "Running $(COVERAGE_PKGS) with -coverpkg=./... (log: $(COVERAGE_DIR)/test.log)..."
	@go test -count=1 -coverpkg=./... $(COVERAGE_PKGS) -args -test.gocoverdir="$(COVERAGE_DIR)/covdata" \
		> "$(COVERAGE_DIR)/test.log" 2>&1; rc=$$?; \
	go tool covdata textfmt -i="$(COVERAGE_DIR)/covdata" -o "$(COVERAGE_DIR)/coverage.out" || exit 1; \
	go tool cover -func="$(COVERAGE_DIR)/coverage.out" > "$(COVERAGE_DIR)/func.txt" || exit 1; \
	mod="$$(go list -m)/"; \
	echo "Functions at 0.0%:"; \
	awk -v m="$$mod" '$$NF == "0.0%" { f = $$1; if (index(f, m) == 1) f = substr(f, length(m) + 1); print "  " f " " $$2 }' "$(COVERAGE_DIR)/func.txt"; \
	echo "$$(awk '$$NF == "0.0%"' "$(COVERAGE_DIR)/func.txt" | wc -l | tr -d ' ') of $$(grep -vc '^total:' "$(COVERAGE_DIR)/func.txt") functions at 0.0%"; \
	tail -n 1 "$(COVERAGE_DIR)/func.txt"; \
	if [ $$rc -ne 0 ]; then \
		echo "go test failed (exit $$rc):"; \
		grep -E '^(--- FAIL|FAIL)' "$(COVERAGE_DIR)/test.log"; \
	fi; \
	exit $$rc

test-race:
	@echo "Running tests with race detection..."
	@go test -race ./internal/... ./tests/integration/...

# CI-equivalent test run: race detector, no cache, excludes integration tests
# Mirrors the pipeline command exactly so devs can reproduce CI locally.
test-ci:
	@echo "Running CI-equivalent test suite (race detector, no cache)..."
	@go test -race -count=1 -timeout 20m $$(go list ./... | grep -v /tests/integration)

test-aws-mock:
	@echo "Running AWS integration tests with mocks..."
	@FERRET_TEST_MODE=true go test -v ./tests/integration/...

test-validators:
	@echo "Running validator unit tests..."
	@go test -v ./internal/validators/...

test-clean:
	@echo "Cleaning test artifacts..."
	@rm -f coverage.out coverage.html
	@go clean -testcache

# Benchmark tests
benchmark:
	@echo "Running benchmark tests..."
	@go test -bench=. -benchmem ./internal/... ./tests/integration/...

# Test with verbose output and debug logging
test-debug:
	@echo "Running tests with debug output..."
	@FERRET_DEBUG=1 FERRET_TEST_MODE=true go test -v ./internal/... ./tests/integration/...

# Container targets (supports Docker and Finch)
container-build:
	@echo "Building container image with version information..."
	@./scripts/container-build.sh

container-run:
	@echo "Running container..."
	@if command -v docker >/dev/null 2>&1; then \
		docker run -p 127.0.0.1:8080:8080 --rm ferret-scan:latest --web --port 8080; \
	elif command -v finch >/dev/null 2>&1; then \
		finch run -p 127.0.0.1:8080:8080 --rm ferret-scan:latest --web --port 8080; \
	else \
		echo "Error: Neither Docker nor Finch found"; \
		exit 1; \
	fi

container-test:
	@echo "Testing container health..."
	@CONTAINER_CMD=""; \
	if command -v docker >/dev/null 2>&1; then \
		CONTAINER_CMD="docker"; \
	elif command -v finch >/dev/null 2>&1; then \
		CONTAINER_CMD="finch"; \
	else \
		echo "Error: Neither Docker nor Finch found"; \
		exit 1; \
	fi; \
	$$CONTAINER_CMD run -d --name ferret-test -p 127.0.0.1:8081:8080 ferret-scan:latest --web --port 8080; \
	sleep 5; \
	curl -f http://127.0.0.1:8081/health || { $$CONTAINER_CMD stop ferret-test; $$CONTAINER_CMD rm ferret-test; exit 1; }; \
	$$CONTAINER_CMD stop ferret-test; \
	$$CONTAINER_CMD rm ferret-test; \
	echo "✓ Container test passed with $$CONTAINER_CMD"

# GoReleaser and versioning targets
release-snapshot:
	@echo "Building snapshot release with GoReleaser..."
	@goreleaser build --snapshot --clean

release-test:
	@echo "Testing GoReleaser configuration..."
	@goreleaser check

# Surface parity (#907): the golden-corpus inputs, and CORPUS=<dir> when set, through the host CLI,
# the host web UI on 127.0.0.1, the container CLI and the container web UI published on 127.0.0.1
# only, diffed. Builds the image from this checkout unless SURFACE_PARITY_ARGS passes --image.
# A green run on all four surfaces is what scripts/pr-checklist.sh reports as dimension 14.
# docs/testing/SURFACE_PARITY.md documents the flags, the output and the allowlist.
.PHONY: surface-parity surface-parity-inputs
surface-parity:
	@./scripts/surface-parity.sh $(SURFACE_PARITY_ARGS)

# Write the golden-corpus inputs to SURFACE_PARITY_INPUTS (an absolute directory) and stop, for
# running one surface by hand.
surface-parity-inputs:
	@test -n "$(SURFACE_PARITY_INPUTS)" || { echo "set SURFACE_PARITY_INPUTS=/absolute/dir"; exit 2; }
	@GOLDEN_DUMP_DIR="$(SURFACE_PARITY_INPUTS)" go test -count=1 -run '^TestDumpInputs$$' ./internal/goldencorpus/

# Test cleanup functionality
test-cleanup:
	@echo "🧪 Testing cleanup functionality..."
	@echo ""
	@echo "📋 Available cleanup options:"
	@echo "✅ make clean              - Build artifacts only"
	@echo "✅ make clean-all          - All development artifacts"
	@echo "✅ make clean-precommit    - Pre-commit hooks from current project"
	@echo "✅ make uninstall          - System-wide installation"
	@echo "✅ make clean-everything   - Complete cleanup"
	@echo ""
	@echo "📋 Script-based cleanup:"
	@echo "✅ scripts/install-system.sh uninstall - Interactive uninstall"
	@echo ""
	@echo "📖 Documentation:"
	@echo "✅ docs/UNINSTALL.md       - Complete uninstall guide"
	@echo "✅ docs/INSTALL.md         - Includes uninstall section"
	@echo ""
	@echo "🎯 Test uninstall help:"
	@scripts/install-system.sh --help | grep -A 2 -B 2 uninstall || echo "Help text available"

# Test what files will be included in release
release-files-test:
	@echo "🧪 Testing release file inclusion..."
	@echo ""
	@echo "📦 Essential files for release:"
	@echo "✅ Binary: ferret-scan (built by GoReleaser)"
	@echo -n "✅ Installation script: "; [ -f "scripts/install-system.sh" ] && echo "scripts/install-system.sh ✓" || echo "❌ MISSING"
	@echo -n "✅ Pre-commit setup: "; [ -f "scripts/setup-pre-commit.sh" ] && echo "scripts/setup-pre-commit.sh ✓" || echo "❌ MISSING"
	@echo -n "✅ Configuration: "; [ -f "examples/ferret.yaml" ] && echo "examples/ferret.yaml → config.yaml ✓" || echo "❌ MISSING"
	@echo -n "✅ Quick install guide: "; [ -f "docs/INSTALL.md" ] && echo "docs/INSTALL.md ✓" || echo "❌ MISSING"
	@echo -n "✅ Documentation: "; [ -d "docs" ] && echo "docs/ ✓" || echo "❌ MISSING"
	@echo -n "✅ Pre-commit examples: "; [ -f ".pre-commit-config-examples.yaml" ] && echo ".pre-commit-config-examples.yaml ✓" || echo "❌ MISSING"
	@echo ""
	@echo "🎯 Release archive will contain:"
	@echo "   ferret-scan_v1.0.0_linux_amd64/"
	@echo "   ├── ferret-scan                    # Main binary"
	@echo "   ├── docs/INSTALL.md                # Quick installation guide"
	@echo "   ├── README.md                      # Full documentation"
	@echo "   ├── config.yaml                    # Ready-to-use config"
	@echo "   ├── scripts/"
	@echo "   │   ├── install-system.sh          # System installation"
	@echo "   │   └── setup-pre-commit.sh        # Pre-commit setup (deprecated)"
	@echo "   ├── docs/                          # Complete documentation"
	@echo "   ├── examples/                      # Configuration examples"
	@echo "   └── .pre-commit-config*.yaml       # Pre-commit configurations"
	@echo ""
	@echo "🚀 User workflow after download:"
	@echo "   1. tar -xzf ferret-scan_v1.0.0_linux_amd64.tar.gz"
	@echo "   2. cd ferret-scan_v1.0.0_linux_amd64"
	@echo "   3. sudo scripts/install-system.sh"
	@echo "   4. scripts/setup-pre-commit.sh"

# No `changelog` generator target. CHANGELOG.md is hand-maintained prose; `git-chglog --output
# CHANGELOG.md` rewrote the whole file from commit subjects, dropping the [Unreleased] section
# entirely. The target existed and would have destroyed ~43,000 words on anyone who ran it. Write
# the entry by hand, as a fragment under changelog.d/ in the PR that makes the change (#821);
# `make changelog-preview` shows what the next release will add.

# Version management targets
version-status:
	@echo "Checking version status..."
	@./scripts/version-helper.sh status

version-next:
	@echo "Next version:"
	@./scripts/version-helper.sh next

version-bump:
	@echo "Creating next version tag..."
	@./scripts/version-helper.sh bump

version-release:
	@echo "Creating and releasing next version..."
	@./scripts/version-helper.sh release

check-commits:
	@echo "Checking commit message format..."
	@./scripts/check-commit-format.sh

check-commits-range:
	@echo "Checking commit message format for range: $(RANGE)"
	@./scripts/check-commit-format.sh $(RANGE)

version:
	@echo "Current version information:"
	@./bin/ferret-scan --version 2>/dev/null || echo "Binary not built. Run 'make build' first."

# Check Go version consistency across project
check-tlds: ## Compare the embedded IANA TLD snapshot against the live root zone (warns, never fails)
	@scripts/check-tlds.sh check

# The repository self-scan (#927), exactly as CI runs it: .ferret-scan/selfscan.yaml and the reviewed
# suppression ledger, shippable files with every check and *_test.go with SECRETS, HIGH blocks.
# SELF_SCAN_ARGS passes options: SELF_SCAN_ARGS='--base origin/main' adds the new / lost / changed
# findings against main (TEST_PLAN dimension 15). docs/testing/SELF_SCAN.md is the guide.
.PHONY: self-scan
self-scan: ## Scan this repository as CI does; HIGH findings fail unless the ledger records a decision
	@./scripts/self-scan.sh $(SELF_SCAN_ARGS)

check-go-version:
	@echo "🔍 Checking Go version consistency..."
	@./scripts/go-version.sh check

# The release version, in every place the repository names one for a user to copy: the scanner the
# published pre-commit hook installs (.pre-commit-hooks.yaml, #1315), every `rev: vX.Y.Z` of this
# hook in the README, the guides, the examples and the install scripts, and every image tag in a
# guide. A hook pinned with `rev: vX.Y.Z` has to run scanner X.Y.Z, so the commit a release is tagged
# on names that release: `make set-release-version VERSION=X.Y.Z` writes every place before the tag,
# and `make check-release-version VERSION=X.Y.Z` says whether the tree is ready to be tagged as X.Y.Z
# (with no VERSION: whether every place names the release the hook installs). Every workflow a
# release tag starts checks the hook file as its first step, and release-version-check.yml checks
# every place on each pull request. docs/RELEASE_PROCESS.md has the order of the steps.
.PHONY: check-release-version set-release-version
check-release-version:
	@./scripts/release-version.sh check $(if $(VERSION),"v$(patsubst v%,%,$(VERSION))")

set-release-version:
	@test -n "$(VERSION)" || { echo "usage: make set-release-version VERSION=X.Y.Z" >&2; exit 2; }
	@./scripts/release-version.sh set "$(VERSION)"

# Sync Go version across all project files
# Render the changelog.d/ fragments into a dated CHANGELOG.md section below [Unreleased] and git rm
# them (#647, #821). Normally run by .github/workflows/changelog-promote.yml when a release tag is
# pushed.
promote-changelog:
	@./scripts/promote-changelog.sh $(TAG)

# Print, without writing anything, the section the next release would add to CHANGELOG.md: every
# fragment under changelog.d/ (and any old-style entry left under [Unreleased]) under its heading.
changelog-preview:
	@go run ./internal/tools/changelogrender -tag vNEXT

sync-go-version:
	@echo "🔄 Synchronizing Go version across project..."
	@./scripts/go-version.sh all
	@echo "✅ Go version synchronized"
	@echo ""
	@echo "📝 Updated files may need to be committed:"
	@echo "   git add go.mod .go-version Dockerfile .gitlab-ci.yml"
	@echo "   git commit -m 'chore: sync Go version to $(shell cat .go-version)'"

# Real-file corpus: the standing instrument behind TEST_PLAN dimension 9 and the other dimensions a
# real document can answer (CORPUS_PLAN.md in the corpus root). The corpus lives next to this
# repository, ../ferret-corpus, or CORPUS=<dir> (or $FERRET_CORPUS_DIR), and is never committed.
# PRIVATE=1 adds the operator's private set, which is reported as aggregates only.
.PHONY: corpus-fetch corpus-ab corpus-baseline

# Fetch, top up and verify the public set (licence-clean files in every format the router reads,
# one MANIFEST.tsv row each); idempotent, and a complete corpus is checked without a network call.
corpus-fetch:
	@./scripts/corpus-fetch.sh $(if $(CORPUS),--corpus $(CORPUS),)

# BASE (default origin/main) against HEAD (default HEAD) on every dimension; takes long, see the log.
corpus-ab:
	@./scripts/corpus-ab.sh $(or $(BASE),origin/main) $(or $(HEAD),HEAD) $(if $(CORPUS),--corpus $(CORPUS),) $(if $(PRIVATE),--include-private,)

# Record BASE (default origin/main) as <corpus>/baselines/<sha>.json, which later A/Bs and the
# standing timing fixtures read.
corpus-baseline:
	@./scripts/corpus-ab.sh --baseline $(or $(BASE),origin/main) $(if $(CORPUS),--corpus $(CORPUS),) $(if $(PRIVATE),--include-private,)
