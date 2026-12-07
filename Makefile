.PHONY: dev run build test report docs

ifeq ($(OS),Windows_NT)
SHELL := cmd.exe

dev:
	@-taskkill /F /IM bei3mat6.exe >NUL 2>&1
	@powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
	@start "" build\windows\bei3mat6.exe --synthetic

run:
	@powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
	@start "" build\windows\bei3mat6.exe

build:
	@powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1

test:
	@set CGO_ENABLED=1&& go test ./... -count=1

report:
	@python scripts/ci-report.py --ext

docs:
	@python scripts/check-docs.py

else
UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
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
else
dev:
	@pkill -x bei3mat6 2>/dev/null || true
	@mkdir -p build/linux && go build -trimpath -o build/linux/bei3mat6 .
	@./build/linux/bei3mat6 --synthetic

run:
	@mkdir -p build/linux && go build -trimpath -o build/linux/bei3mat6 .
	@./build/linux/bei3mat6

build:
	@mkdir -p build/linux && go build -trimpath -o build/linux/bei3mat6 .
endif

test:
	@CGO_ENABLED=1 go test ./... -count=1

report:
	@python3 scripts/ci-report.py --ext

docs:
	@python3 scripts/check-docs.py

endif
