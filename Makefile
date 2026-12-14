.PHONY: build test

build:
	GOWORK=off go build -mod=readonly -o pingwaf-waf.exe .

test:
	GOWORK=off go test -mod=readonly ./...
