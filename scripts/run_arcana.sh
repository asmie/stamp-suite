#!/bin/sh
# Run from a fresh stamp-suite checkout as an ordinary user in an isolated VM.
set -eu
test "$(uname -s)" = FreeBSD
test "$(id -u)" -ne 0
mkdir evidence
uname -a > evidence/platform.txt
rustc -Vv >> evidence/platform.txt
python3 --version >> evidence/platform.txt
peers="$(mktemp -d)/peers"
trap 'tail -n 40 evidence/*.log' EXIT
python3 scripts/fetch_interop_peers.py --suite arcana "$peers" > evidence/fetch.log 2>&1
make -C "$peers/arcana" -j2 WITHOUT_TESTS=yes > evidence/arcana-build.log 2>&1
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo build --locked --features ttl-nix > evidence/stamp-build.log 2>&1
# A cfg change must not silently turn the native marking check into zero tests.
cargo test --locked --features ttl-nix --test sender_measurement_test \
    sender_cos_marks_probes_and_observes_reverse_ecn_on_the_wire -- --exact \
    > evidence/sender-cos.log 2>&1
grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored' evidence/sender-cos.log
python3 scripts/interop_apps.py --suite arcana --peer-dir "$peers" \
    --report evidence/reports/arcana.json --case-dir evidence/cases
trap - EXIT
