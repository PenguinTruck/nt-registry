test:
	bun test

check:
	bun build --target=bun --outdir=/tmp/nr-check src/cli.ts && rm -rf /tmp/nr-check

clean:
	rm -rf node_modules /tmp/nr-check

.PHONY: test check clean
