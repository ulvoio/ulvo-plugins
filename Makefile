.PHONY: check fmt-check vet test tools-test

# The saved-answer tests of tools/upstream-watch.sh (no network).
tools-test:
	sh tools/test-upstream-watch.sh

check: fmt-check vet test

fmt-check:
	@out="$$(gofmt -l .)"; \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

test:
	go test -race ./...
