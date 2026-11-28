#!/usr/bin/env bash
# Bounded formal proofs for the ckb-agility lock (Kani and CBMC).
#
# Each proof runs alone in a transient systemd unit with a hard memory cap and
# no swap, at low priority. A proof that runs out of memory is killed alone and
# reported as oom-kill; it cannot take the machine down.
#
# Usage: verification/run.sh [kani|cbmc|all] [NAME_FILTER]   (default: all)
# Env:   FV_MEM (default 16G), FV_TIMEOUT seconds per proof (default 1200),
#        FV_LOG: append one line per proof (start end seconds result peak name).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
mem=${FV_MEM:-16G}
limit=${FV_TIMEOUT:-1200}
what=${1:-all}
filter=${2:-}
work=$(mktemp -d /tmp/agility-fv-run.XXXXXX)
trap 'rm -rf "$work"' EXIT
fail=0
count=0

# run_capped NAME CWD CMD...: run CMD in a capped unit; print verdict, peak memory, and time.
run_capped() {
    local name=$1 cwd=$2
    shift 2
    if [ -n "$filter" ] && [[ "$name" != *"$filter"* ]]; then return 0; fi
    count=$((count + 1))
    local log="$work/run.log"
    local start end unit
    start=$(date +%s.%N)
    unit=$(systemd-run --user --wait --collect -p MemoryMax="$mem" -p MemorySwapMax=0 \
        -p WorkingDirectory="$cwd" -E PATH="$PATH" -E HOME="$HOME" \
        -p StandardOutput="truncate:$log" -p StandardError=inherit \
        ionice -c3 nice -n19 timeout "$limit" "$@" 2>&1 || true)
    end=$(date +%s.%N)
    local result peak time verdict
    result=$(grep -oP 'Finished with result: \K\S+' <<<"$unit" || echo unknown)
    peak=$(grep -oP 'Memory peak: \K\S+' <<<"$unit" || echo ?)
    time=$(grep -oP 'Service runtime: \K.*' <<<"$unit" || echo ?)
    # PASS needs the success line. For Kani, every cover property must also be
    # satisfied ("N of N cover properties satisfied"), so no proof passes vacuously.
    local covers_ok=1
    if grep -q 'cover properties satisfied' "$log" \
        && ! grep -qP '\*\* (\d+) of \1 cover properties satisfied' "$log"; then
        covers_ok=0
    fi
    if grep -qE 'VERIFICATION:- SUCCESSFUL|^VERIFICATION SUCCESSFUL' "$log" && [ "$covers_ok" = 1 ]; then
        verdict=PASS
    else
        verdict=FAIL
        fail=1
    fi
    printf '%-4s %-58s %-10s peak %-8s %s\n' "$verdict" "$name" "$result" "$peak" "$time"
    if [ -n "${FV_LOG:-}" ]; then
        awk -v s="$start" -v e="$end" -v r="$result" -v p="$peak" -v n="$name" -v v="$verdict" \
            'BEGIN { printf "%d %d %.2f %s %s %s %s\n", s, e, e - s, v, r, p, n }' >> "$FV_LOG"
    fi
    if [ "$verdict" = FAIL ]; then
        grep -E 'Status: FAILURE|Status: UNSATISFIABLE|FAILURE$|^error|cover properties satisfied' -B 1 -A 2 "$log" | head -16 || true
    fi
}

if [ "$what" = kani ] || [ "$what" = all ]; then
    # Compile once at low priority so the timed proofs measure checking only.
    (cd "$here/kani" && ionice -c3 nice -n19 cargo kani --only-codegen -Z unstable-options -Z stubbing >/dev/null 2>&1) || true
    harnesses=(
        verify_lock_proofs::verify_lock_exact_decision
        verify_lock_proofs::error_codes_distinct_and_nonzero
        lock_range_proofs::small_witness_any_bytes
        lock_range_proofs::full_size_lock_only
        lock_range_proofs::full_size_with_tail
        lock_range_proofs::near_size_witness_too_short_rejected
        sighash_proofs::add_witness_format
        sighash_proofs::zeroed_witness_equals_zeroed_copy
        sighash_proofs::zeroed_witness_real_size
        entry_proofs::entry_accepts_only_with_exact_sighash
        entry_proofs::entry_exit_codes
        entry_proofs::entry_passes_args_unchanged
    )
    for h in "${harnesses[@]}"; do
        run_capped "kani:$h" "$here/kani" cargo kani -Z stubbing --exact --harness "$h"
    done
fi

if [ "$what" = cbmc ] || [ "$what" = all ]; then
    cbmc=$(ls -d "$HOME"/.kani/kani-*/bin/cbmc | sort -V | tail -1)
    c="$here/../crates/agility-crypto/c"
    python3 "$here/cbmc/gen.py" "$work/gen"
    cp "$here"/cbmc/*.c "$work/gen/"
    g="$work/gen"
    checks=(--bounds-check --pointer-check --signed-overflow-check --undefined-shift-check)
    run_capped "cbmc:keccak_round_equals_fips202" "$g" "$cbmc" round.c "${checks[@]}" --unwind 26 --unwinding-assertions
    run_capped "cbmc:keccakf_loop_wrapper_1_round" "$g" "$cbmc" keccakf_loop.c -DNROUNDS=1 "${checks[@]}" --unwind 26 --unwinding-assertions
    run_capped "cbmc:keccakf_loop_wrapper_2_rounds" "$g" "$cbmc" keccakf_loop.c -DNROUNDS=2 "${checks[@]}" --unwind 26 --unwinding-assertions
    run_capped "test:keccakf_24_rounds_vs_haetae_keccak" "$g" sh -c \
        "cc -O2 -o kdiff keccakf_vs_haetae.c prim_shake_real.c haetae_perm.c -I '$c/glue' -I '$c/haetae/src' -I '$c/haetae/include' -DHAETAE_CONFIG_MODE=HAETAE_MODE5 && ./kdiff"
    run_capped "cbmc:round_constants_equal_fips202" "$g" "$cbmc" round_constants.c --unwind 260 --unwinding-assertions
    # One proof per SHAKE call shape on the QR-UOV verify path (listed by gen.py from the source).
    while read -r label defs; do
        # shellcheck disable=SC2086
        run_capped "cbmc:sponge_$label" "$g" "$cbmc" sponge.c -I "$c/glue" $defs "${checks[@]}" --unwind 4400 --unwinding-assertions
    done < "$g/shapes.txt"
    run_capped "cbmc:haetae_glue_verify_contract" "$g" "$cbmc" glue_h.c -I "$c/glue" -I "$c/haetae/include" -DHAETAE_CONFIG_MODE=HAETAE_MODE5 "${checks[@]}" --unwind 300 --unwinding-assertions
    run_capped "cbmc:qruov_glue_verify_contract" "$g" "$cbmc" glue_q.c -I "$c/glue" -I "$c/qruov/src" -I "$c/qruov/src/opt" -DQRUOV_PARAM_1q127L3 -DPRG_IS_AES=0 "${checks[@]}" --unwind 300 --unwinding-assertions
    run_capped "cbmc:riscv_memchr_correct" "$g" "$cbmc" memchr_h.c -I "$c/glue/libc" -I "$c/glue" "${checks[@]}" --unwind 10 --unwinding-assertions
fi

if [ "$count" -eq 0 ]; then
    echo "no proof matched '$filter'" >&2
    exit 2
fi
exit $fail
