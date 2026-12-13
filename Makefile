# Development and release tasks for the github.com/xor-gate/rc_persistent_login Roundcube plugin.
# Run `make help` for an overview.

PLUGIN         := rc_persistent_login
PACKAGE        := xor-gate/$(PLUGIN)
COMPOSER       ?= composer
PHP            ?= php
PHPIZE         ?= phpize
PHP_CONFIG     ?= php-config
GIT            ?= git
GH             ?= gh
REMOTE         ?= origin
RELEASE_BRANCH ?= master
DIST_DIR       ?= dist

XDEBUG_VERSION := 3.5.3
XDEBUG_SHA256  := f073de91bea046106abf4d6071c963ea71e58571df6ce58948ceca89d121cb2d

VERSION_RE := ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$$
TAG         = v$(VERSION)
DIST_ZIP    = $(DIST_DIR)/$(PLUGIN)-$(TAG).zip

.DEFAULT_GOAL := help
.PHONY: help install lint validate test coverage coverage-local audit check dist release release-guard packagist-update clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.test-vendor/autoload.php: tests/composer.json
	$(COMPOSER) --working-dir=tests install --no-interaction --no-progress
	@touch $@

install: .test-vendor/autoload.php ## Install PHPUnit dependencies

lint: ## Syntax-check all tracked PHP files
	@$(GIT) ls-files -z '*.php' '*.php.dist' '*.inc' | xargs -0 -n1 $(PHP) -l >/dev/null && echo "lint: OK"

validate: ## Validate composer.json (strict)
	$(COMPOSER) validate --strict --no-check-all --no-check-lock

test: .test-vendor/autoload.php ## Run the PHPUnit test suite
	.test-vendor/bin/phpunit --debug

coverage: .test-vendor/autoload.php ## Run PHPUnit and generate coverage reports
	@mkdir -p coverage
	XDEBUG_MODE=coverage $(PHP) $(if $(XDEBUG_MODULE),-d zend_extension="$(XDEBUG_MODULE)") \
		.test-vendor/bin/phpunit --testsuite rc_persistent_login --colors=never \
		--coverage-text=coverage/summary.txt --only-summary-for-coverage-text \
		--coverage-html coverage/html --coverage-clover coverage/clover.xml
	@cat coverage/summary.txt

coverage-local: ## Run coverage with installed or locally cached Xdebug
	@set -eu; \
	if $(PHP) -r 'exit(extension_loaded("xdebug") ? 0 : 1);'; then \
		$(MAKE) coverage; exit; \
	fi; \
	key=$$($(PHP) -r 'echo hash("sha256", implode("|", [PHP_BINARY, PHP_VERSION, PHP_OS, php_uname("m"), PHP_ZTS, PHP_DEBUG, PHP_INT_SIZE]));'); \
	cache="$(CURDIR)/.phpunit.cache/xdebug/$(XDEBUG_VERSION)-$$key"; \
	module="$$cache/xdebug.so"; \
	if test ! -f "$$module"; then \
		version=$$($(PHP) -r 'echo PHP_VERSION;'); \
		if ! command -v "$(PHPIZE)" >/dev/null || ! command -v "$(PHP_CONFIG)" >/dev/null \
			|| test "$$version" != "$$($(PHP_CONFIG) --version)"; then \
			echo 'error: build requires phpize and php-config matching PHP (override PHPIZE and PHP_CONFIG if needed)' >&2; exit 1; \
		fi; \
		php_config=$$(command -v "$(PHP_CONFIG)"); \
		mkdir -p "$$cache"; \
		build=$$(mktemp -d "$$cache/build.XXXXXX"); \
		( cd "$$build"; \
		trap 'rm -f xdebug.tgz build.log candidate.so; rm -rf xdebug-$(XDEBUG_VERSION); rmdir "$$build"' 0; \
		echo 'Building Xdebug $(XDEBUG_VERSION) for local coverage'; \
		curl -fsSL https://pecl.php.net/get/xdebug-$(XDEBUG_VERSION).tgz -o xdebug.tgz; \
		printf '%s  xdebug.tgz\n' '$(XDEBUG_SHA256)' | shasum -a 256 -c -; \
		tar -xzf xdebug.tgz xdebug-$(XDEBUG_VERSION); \
		if ! (cd xdebug-$(XDEBUG_VERSION) && $(PHPIZE) && \
			./configure --with-php-config="$$php_config" && $(MAKE)) > build.log 2>&1; then \
			cat build.log >&2; exit 1; \
		fi; \
		cp xdebug-$(XDEBUG_VERSION)/modules/xdebug.so candidate.so; \
		$(PHP) -d zend_extension="$$build/candidate.so" -r 'exit(extension_loaded("xdebug") ? 0 : 1);'; \
		mv candidate.so "$$module" ); \
	else \
		echo "Reusing cached Xdebug $(XDEBUG_VERSION)"; \
	fi; \
	$(MAKE) coverage XDEBUG_MODULE="$$module"

audit: .test-vendor/autoload.php ## Check PHPUnit dependencies for known vulnerabilities
	$(COMPOSER) --working-dir=tests audit

check: validate lint test ## Run all checks (CI and release gate)

dist: ## Build release zip from tag: make dist VERSION=6.0.0
	@test -n "$(VERSION)" || { echo "error: VERSION is required, e.g. make dist VERSION=6.0.0" >&2; exit 1; }
	@$(GIT) rev-parse -q --verify "refs/tags/$(TAG)" >/dev/null || { echo "error: tag $(TAG) does not exist" >&2; exit 1; }
	@mkdir -p $(DIST_DIR)
	$(GIT) archive --format=zip --prefix=$(PLUGIN)/ -o $(DIST_ZIP) $(TAG)
	@echo "created $(DIST_ZIP)"

release-guard:
	@test -n "$(VERSION)" || { echo "error: VERSION is required, e.g. make release VERSION=6.0.0-rc.1" >&2; exit 1; }
	@echo "$(VERSION)" | grep -Eq '$(VERSION_RE)' || { echo "error: VERSION '$(VERSION)' is not X.Y.Z[-alpha|beta|rc.N]" >&2; exit 1; }
	@test "$$($(GIT) branch --show-current)" = "$(RELEASE_BRANCH)" || { echo "error: releases are made from '$(RELEASE_BRANCH)' (override with RELEASE_BRANCH=...)" >&2; exit 1; }
	@test -z "$$($(GIT) status --porcelain)" || { echo "error: working tree is not clean" >&2; exit 1; }
	@$(GIT) fetch -q $(REMOTE) $(RELEASE_BRANCH) --tags
	@test "$$($(GIT) rev-parse HEAD)" = "$$($(GIT) rev-parse $(REMOTE)/$(RELEASE_BRANCH))" || { echo "error: $(RELEASE_BRANCH) is not in sync with $(REMOTE)/$(RELEASE_BRANCH)" >&2; exit 1; }
	@! $(GIT) rev-parse -q --verify "refs/tags/$(TAG)" >/dev/null || { echo "error: tag $(TAG) already exists" >&2; exit 1; }
	@command -v $(GH) >/dev/null || { echo "error: GitHub CLI '$(GH)' not found (brew install gh)" >&2; exit 1; }
	@$(GH) auth status >/dev/null 2>&1 || { echo "error: '$(GH)' is not authenticated (gh auth login)" >&2; exit 1; }

release: release-guard check ## Tag, push, build zip and create GitHub release: make release VERSION=6.0.0-rc.1
	$(GIT) tag -a $(TAG) -m "Release $(TAG)"
	$(GIT) push $(REMOTE) $(TAG)
	$(MAKE) dist VERSION=$(VERSION)
	$(GH) release create $(TAG) $(DIST_ZIP) --title "$(TAG)" --generate-notes --verify-tag \
		$(if $(findstring -,$(VERSION)),--prerelease,)
	@echo "released $(TAG); Packagist updates via the GitHub hook (or run: make packagist-update)"

packagist-update: ## Trigger a Packagist update manually (needs PACKAGIST_USERNAME, PACKAGIST_API_TOKEN)
	@test -n "$$PACKAGIST_USERNAME" -a -n "$$PACKAGIST_API_TOKEN" || { echo "error: set PACKAGIST_USERNAME and PACKAGIST_API_TOKEN in the environment" >&2; exit 1; }
	@printf 'url = "https://packagist.org/api/update-package?username=%s&apiToken=%s"\n' "$$PACKAGIST_USERNAME" "$$PACKAGIST_API_TOKEN" | \
		curl -fsS -K - -X POST -H 'Content-Type: application/json' \
		-d '{"repository":{"url":"https://packagist.org/packages/$(PACKAGE)"}}' && echo

clean: ## Remove build artifacts
	rm -rf $(DIST_DIR) .phpunit.cache
