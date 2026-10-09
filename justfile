default: check

dev:
    go run ./cmd/codex-autologin

format:
    gofumpt -w .
    nix fmt .

lint:
    go vet ./...
    golangci-lint run

test:
    go test ./...
    node --test cmd/codex-autologin/userscript.test.js

check: format lint test
