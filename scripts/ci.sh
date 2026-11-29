#!/usr/bin/env bash
# Runs the checks and tests, in the Dockerfile's test stage or locally:
#   lint       gofmt and go vet
#   unit       every test that needs no database, with the race detector
#   end-to-end the tests that need PostgreSQL, against a throwaway server
# When GITHUB_STATUS_TOKEN and GIT_COMMIT_SHA are set, each result is posted
# to GitHub as a commit status. Exits non-zero if anything fails, which stops
# the Docker build and so the deploy.
set -u
cd "$(dirname "$0")/.."

REPO=${GITHUB_REPOSITORY:-Qovery/grokbot-bridge}
SHA=${GIT_COMMIT_SHA:-}
TOKEN=${GITHUB_STATUS_TOKEN:-}
URL=${STATUS_TARGET_URL:-}
failed=0

status() { # context state description
	echo "[$1] $2: $3"
	[ -n "$TOKEN" ] && [ -n "$SHA" ] || return 0
	local target=""
	[ -n "$URL" ] && target=",\"target_url\":\"$URL\""
	curl -fsS -m 10 -o /dev/null -X POST \
		-H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
		"https://api.github.com/repos/$REPO/statuses/$SHA" \
		-d "{\"state\":\"$2\",\"context\":\"$1\",\"description\":\"${3:0:139}\"$target}" ||
		echo "could not post the $1 status to GitHub" >&2
}

summary() { # log file -> "12 passed, 3 skipped in 40s"
	local pass fail skip
	pass=$(grep -c -- '--- PASS' "$1")
	fail=$(grep -c -- '--- FAIL' "$1")
	skip=$(grep -c -- '--- SKIP' "$1")
	if [ "$fail" -gt 0 ]; then
		echo "$fail failed, $pass passed: $(grep -- '--- FAIL' "$1" | head -3 | awk '{print $3}' | paste -sd ' ' -)"
	else
		echo "$pass passed${2:+, $2}"
	fi
}

for c in lint unit end-to-end; do status "tests / $c" pending "Running in the Qovery build"; done

# Lint
start=$(date +%s)
unformatted=$(gofmt -l . 2>&1)
if [ -n "$unformatted" ]; then
	status "tests / lint" failure "Not gofmt-formatted: $(echo "$unformatted" | paste -sd ' ' -)"
	failed=1
elif ! go vet ./... >/tmp/vet.log 2>&1; then
	cat /tmp/vet.log
	status "tests / lint" failure "go vet: $(head -1 /tmp/vet.log)"
	failed=1
else
	status "tests / lint" success "gofmt and go vet clean in $(($(date +%s) - start))s"
fi

# Unit tests: everything that runs without a database.
start=$(date +%s)
env -u TEST_DATABASE_URL -u TEST_GATEWAY_DB_A -u TEST_GATEWAY_DB_B go test -race -count=1 -v ./... >/tmp/unit.log 2>&1
code=$?
grep -E -- '^(--- |ok|FAIL|panic)' /tmp/unit.log
if [ $code -ne 0 ]; then
	status "tests / unit" failure "$(summary /tmp/unit.log)"
	failed=1
else
	status "tests / unit" success "$(summary /tmp/unit.log "in $(($(date +%s) - start))s")"
fi

# End-to-end tests: the ones that skipped above because they need PostgreSQL.
e2e=$(grep -- '--- SKIP' /tmp/unit.log | awk '{print $3}' | sort -u | paste -sd '|' -)
if [ -z "$e2e" ]; then
	status "tests / end-to-end" failure "No end-to-end tests found"
	failed=1
else
	start=$(date +%s)
	if [ -z "${TEST_DATABASE_URL:-}" ]; then
		pg=$(mktemp -d)
		initdb -D "$pg/data" -U gbb -A trust >/tmp/pg-init.log 2>&1 &&
			pg_ctl -D "$pg/data" -o "-p 55433 -k $pg -c listen_addresses=localhost" -l "$pg/log" -w start >/dev/null &&
			createdb -h "$pg" -p 55433 -U gbb gbb &&
			createdb -h "$pg" -p 55433 -U gbb gateway_a &&
			createdb -h "$pg" -p 55433 -U gbb gateway_b ||
			{ cat /tmp/pg-init.log "$pg/log" 2>/dev/null; status "tests / end-to-end" error "Could not start PostgreSQL"; exit 1; }
		export TEST_DATABASE_URL="postgres://gbb@localhost:55433/gbb?sslmode=disable"
		export TEST_GATEWAY_DB_A="postgres://gbb@localhost:55433/gateway_a?sslmode=disable"
		export TEST_GATEWAY_DB_B="postgres://gbb@localhost:55433/gateway_b?sslmode=disable"
	fi
	go test -race -count=1 -p 1 -v -run "^($e2e)\$" ./... >/tmp/e2e.log 2>&1
	code=$?
	grep -E -- '^(--- |ok|FAIL|panic)' /tmp/e2e.log
	if [ $code -ne 0 ] || grep -q -- '--- SKIP' /tmp/e2e.log; then
		status "tests / end-to-end" failure "$(summary /tmp/e2e.log)"
		failed=1
	else
		status "tests / end-to-end" success "$(summary /tmp/e2e.log "with PostgreSQL $(postgres --version 2>/dev/null | awk '{print $3}'), in $(($(date +%s) - start))s")"
	fi
	[ -n "${pg:-}" ] && pg_ctl -D "$pg/data" stop >/dev/null 2>&1
fi

exit $failed
