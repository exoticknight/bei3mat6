.PHONY: dev run build test report docs

dev:
	@pkill -x bei3mat6-runtime 2>/dev/null || true
	@pkill -x bei3mat6 2>/dev/null || true
	@./build-macos.sh
	@open build/macos/bei3mat6.app --args --synthetic

run:
	@./build-macos.sh
	@open build/macos/bei3mat6.app

build:
	@./build-macos.sh

test:
	@CGO_ENABLED=1 go test ./... -count=1

report:
	@python3 scripts/ci-report.py --ext

docs:
	@python3 scripts/check-docs.py
