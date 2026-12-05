#!/usr/bin/env bash
# make test-vector: check that both Vector pipelines compile on the pinned Vector
# release and do what they promise, using real Suricata EVE events
# (tests/fixtures/eve-sample.json). Needs Docker; touches no running NIB.
set -euo pipefail
cd "$(dirname "$0")/.."
VECTOR_IMAGE=$(sed -n 's/^ *image: *\(timberio\/vector:.*\)$/\1/p' storage/compose.yaml | head -1)
work=$(mktemp -d "${TMPDIR:-/tmp}/nib-vector-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
python3 tests/vector/make_tests.py tests/fixtures/eve-sample.json "$work"
chmod -R a+rX "$work"
rc=0
for pair in vector:full vector-privacy:privacy; do
  cfg=${pair%%:*}; tests=${pair##*:}
  echo "== storage/$cfg.yaml ($VECTOR_IMAGE)"
  docker run --rm --tmpfs /var/lib/vector -v "$PWD/storage/$cfg.yaml:/etc/vector/$cfg.yaml:ro" \
    "$VECTOR_IMAGE" validate --skip-healthchecks "/etc/vector/$cfg.yaml" >"$work/validate.log" 2>&1 \
    && echo "  ✓ compiles" || { echo "  ✗ does not compile:"; sed 's/^/    /' "$work/validate.log"; rc=1; continue; }
  docker run --rm -v "$PWD/storage/$cfg.yaml:/etc/vector/$cfg.yaml:ro" -v "$work:/t:ro" \
    "$VECTOR_IMAGE" test "/etc/vector/$cfg.yaml" "/t/$tests-tests.json" >"$work/test.log" 2>&1 || rc=1
  grep -v '^ *$' "$work/test.log" | sed 's/^/  /'
done
[ $rc = 0 ] && echo "PASS" || echo "FAIL"
exit $rc
