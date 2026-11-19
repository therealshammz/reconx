.PHONY: all build clean test lint cross windows linux gui docker smoke

VERSION := 2.0.0
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN_DIR := dist

all: build gui

build:
	@echo "Building reconx CLI..."
	go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/reconx ./cmd/reconx/

gui:
	@echo "Building reconx GUI..."
	go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/reconx-gui ./cmd/reconx-gui/

windows:
	@echo "Cross-compiling for Windows..."
	GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/reconx.exe ./cmd/reconx/
	GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/reconx-gui.exe ./cmd/reconx-gui/

linux:
	@echo "Cross-compiling for Linux..."
	GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/reconx-linux ./cmd/reconx/
	GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/reconx-gui-linux ./cmd/reconx-gui/

cross: windows linux
	@echo "Cross-compilation complete."
	@ls -lh $(BIN_DIR)/

test:
	go test ./... -v -cover

lint:
	go vet ./...

clean:
	rm -rf $(BIN_DIR)

docker:
	docker build -t reconx:$(VERSION) .

smoke:
	@echo "Running smoke test..."
	./$(BIN_DIR)/reconx --target 127.0.0.1 --ports top100 --profile quick --no-cve --output json --outdir /tmp/reconx-smoke
	@echo "Smoke test complete. Check /tmp/reconx-smoke/report.json"

run-gui:
	./$(BIN_DIR)/reconx-gui

install:
	sudo cp $(BIN_DIR)/reconx /usr/local/bin/reconx
	sudo cp $(BIN_DIR)/reconx-gui /usr/local/bin/reconx-gui
	@echo "Installed to /usr/local/bin/"