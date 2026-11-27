#!/usr/bin/env bash
# Formal verification SPIKE runner (research only).
#
# Runs each harness alone in a transient systemd unit with a hard memory cap and
# no swap, at low priority. A proof that runs out of memory is killed alone and
# reported as oom-kill; it cannot take the machine down.
#
# Usage: verification/spike/run.sh [kani|cbmc|all]   (default: all)
# Env:   FV_MEM (default 4G), FV_TIMEOUT seconds per proof (default 900)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
mem=${FV_MEM:-4G}
limit=${FV_TIMEOUT:-900}
what=${1:-all}
work=$(mktemp -d /tmp/agility-fv-spike.XXXXXX)
trap 'rm -rf "$work"' EXIT
fail=0

# run_capped NAME CWD CMD...: run CMD in a capped unit; print result, peak memory, and time.
run_capped() {
    local name=$1 cwd=$2
    shift 2
    local log="$work/$name.log"
    local unit
    unit=$(systemd-run --user --wait --collect -p MemoryMax="$mem" -p MemorySwapMax=0 \
        -p WorkingDirectory="$cwd" -E PATH="$PATH" -E HOME="$HOME" \
        -p StandardOutput="truncate:$log" -p StandardError=inherit \
        ionice -c3 nice -n19 timeout "$limit" "$@" 2>&1 || true)
    local result peak time
    result=$(grep -oP 'Finished with result: \K\S+' <<<"$unit" || echo unknown)
    peak=$(grep -oP 'Memory peak: \K\S+' <<<"$unit" || echo ?)
    time=$(grep -oP 'Service runtime: \K.*' <<<"$unit" || echo ?)
    local verdict
    if grep -qE 'VERIFICATION:- SUCCESSFUL|^VERIFICATION SUCCESSFUL' "$log"; then
        verdict=PASS
    else
        verdict=FAIL
        fail=1
    fi
    printf '%-4s %-55s %-10s peak %-8s %s\n' "$verdict" "$name" "$result" "$peak" "$time"
    if [ "$verdict" = FAIL ]; then
        grep -E 'Status: FAILURE|FAILURE$|^error' -A 2 "$log" | head -8 || true
    fi
}

if [ "$what" = kani ] || [ "$what" = all ]; then
    harnesses=(
        verify_lock_core::ok_implies_both_signatures
        verify_lock_full::verify_lock_full_size
        lock_range_model::lock_range_full_size_symbolic_header
        zeroed_witness::zeroed_equals_plain_on_zeroed_copy
        program_entry_model::entry_success_implies_both_and_sighash_order
    )
    for h in "${harnesses[@]}"; do
        run_capped "kani:$h" "$here/kani" cargo kani -Z stubbing --harness "$h"
    done
fi

if [ "$what" = cbmc ] || [ "$what" = all ]; then
    cbmc=$(ls -d "$HOME"/.kani/kani-*/bin/cbmc | sort -V | tail -1)
    c="$here/../../crates/agility-crypto/c"
    python3 "$here/cbmc/gen.py" "$work/gen"
    cp "$here"/cbmc/*.c "$work/gen/"
    g="$work/gen"
    checks=(--bounds-check --pointer-check --signed-overflow-check --undefined-shift-check)
    run_capped "cbmc:keccak_round_equals_fips202" "$g" "$cbmc" round.c --unwind 26 --unwinding-assertions
    run_capped "cbmc:round_constants_equal_fips202" "$g" "$cbmc" round_constants.c --unwind 260 --unwinding-assertions
    # The QR-UOV verify path calls SHAKE with these fixed shapes (qrop.c, prg.c).
    s256=(-DSHAKE_T=shake256 -DSHAKE_INIT=shake256_init -DSHAKE_UPD=shake256_update -DSHAKE_FIN=shake256_digestfinal -DRATE=136)
    s128=(-DSHAKE_T=shake128 -DSHAKE_INIT=shake128_init -DSHAKE_UPD=shake128_update -DSHAKE_FIN=shake128_digestfinal -DRATE=168)
    run_capped "cbmc:sponge_shake256_mu_16+32_to_64" "$g" "$cbmc" sponge.c -I "$c/glue" "${s256[@]}" -DA=16 -DB=32 -DOUT=64 --unwind 300 --unwinding-assertions
    run_capped "cbmc:sponge_shake256_t_64+16_to_82" "$g" "$cbmc" sponge.c -I "$c/glue" "${s256[@]}" -DA=64 -DB=16 -DOUT=82 --unwind 300 --unwinding-assertions
    run_capped "cbmc:sponge_shake128_pi2_16+2_to_2916" "$g" "$cbmc" sponge.c -I "$c/glue" "${s128[@]}" -DA=16 -DB=2 -DOUT=2916 --unwind 3000 --unwinding-assertions
    run_capped "cbmc:sponge_shake128_pi1_16+2_to_4267" "$g" "$cbmc" sponge.c -I "$c/glue" "${s128[@]}" -DA=16 -DB=2 -DOUT=4267 --unwind 4400 --unwinding-assertions
    run_capped "cbmc:haetae_glue_verify_contract" "$g" "$cbmc" glue_h.c -I "$c/glue" -I "$c/haetae/include" -DHAETAE_CONFIG_MODE=HAETAE_MODE5 "${checks[@]}" --unwind 300 --unwinding-assertions
    run_capped "cbmc:qruov_glue_verify_contract" "$g" "$cbmc" glue_q.c -I "$c/glue" -I "$c/qruov/src" -I "$c/qruov/src/opt" -DQRUOV_PARAM_1q127L3 -DPRG_IS_AES=0 "${checks[@]}" --unwind 300 --unwinding-assertions
    run_capped "cbmc:riscv_memchr_correct" "$g" "$cbmc" memchr_h.c -I "$c/glue/libc" -I "$c/glue" --bounds-check --pointer-check --unwind 10 --unwinding-assertions
fi

exit $fail
