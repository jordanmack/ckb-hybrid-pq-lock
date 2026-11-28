#!/usr/bin/env bash
# Mutation checks: each mutant puts one deliberate bug into a COPY of the lock
# source, then runs the proof that must catch it. Every mutant must FAIL its
# proof; a mutant that passes means the proof is too weak.
#
# The real source is never edited. Each copy lives in /tmp/agility-fv-mutant.*.
# Usage: verification/mutants.sh [NAME_FILTER]
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)
filter=${1:-}
bad=0
count=0

# mutant NAME FILE PROOF FROM TO: copy the repo, replace FROM with TO (exactly once) in FILE,
# run PROOF on the copy, and require it to fail.
mutant() {
    local name=$1 file=$2 proof=$3 from=$4 to=$5
    if [ -n "$filter" ] && [[ "$name" != *"$filter"* ]]; then return 0; fi
    count=$((count + 1))
    local tmp
    tmp=$(mktemp -d /tmp/agility-fv-mutant.XXXXXX)
    rsync -a --exclude target --exclude build --exclude .git --exclude executables "$top/" "$tmp/"
    python3 - "$tmp/$file" "$from" "$to" <<'EOF'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path).read()
assert s.count(old) == 1, f"mutation anchor must occur exactly once in {path}: {old!r}"
open(path, "w").write(s.replace(old, new))
EOF
    local out
    out=$(FV_LOG= "$tmp/verification/run.sh" "${proof%%:*}" "${proof#*:}" 2>&1 || true)
    # Caught only if the proof itself failed (a failed check), not a build error,
    # an out-of-memory kill, or a timeout.
    if grep -q '^FAIL' <<<"$out" && ! grep -qE 'oom-kill|timeout|^error' <<<"$out" \
        && grep -qE 'Status: FAILURE|FAILURE$' <<<"$out"; then
        printf 'CAUGHT   %-44s by %s\n' "$name" "${proof#*:}"
    else
        printf 'MISSED   %-44s by %s\n' "$name" "${proof#*:}"
        grep -E '^(PASS|FAIL)' <<<"$out" || true
        bad=1
    fi
    rm -rf "$tmp"
}

core=crates/agility-lock-core/src/lib.rs
entry=contracts/ckb-agility-lock/src/main.rs
shake=crates/agility-crypto/c/glue/prim_shake.c
qglue=crates/agility-crypto/c/glue/qruov_glue.c
hglue=crates/agility-crypto/c/glue/haetae_glue.c
libc=crates/agility-crypto/c/glue/riscv_libc.c

# verify_lock
mutant "skip QR-UOV check" $core kani:verify_lock_exact_decision \
    "    if !qruov_verify(qruov_pk, message, &lock[QRUOV_SIG]) {" "    if false && !qruov_verify(qruov_pk, message, &lock[QRUOV_SIG]) {"
mutant "OR instead of AND" $core kani:verify_lock_exact_decision \
    "    if !haetae_verify(haetae_pk, message, &lock[HAETAE_SIG]) {" "    if !haetae_verify(haetae_pk, message, &lock[HAETAE_SIG]) && !qruov_verify(qruov_pk, message, &lock[QRUOV_SIG]) {"
mutant "skip pubkey hash check" $core kani:verify_lock_exact_decision \
    "    if pubkey_hash(haetae_pk, qruov_pk) != args {" "    if false && pubkey_hash(haetae_pk, qruov_pk) != args {"
mutant "hash only the HAETAE key" $core kani:verify_lock_exact_decision \
    "    if pubkey_hash(haetae_pk, qruov_pk) != args {" "    if pubkey_hash(haetae_pk, &[]) != args {"
mutant "swapped signature slices" $core kani:verify_lock_exact_decision \
    "const HAETAE_SIG: Range<usize> = PUBKEYS_LEN..PUBKEYS_LEN + HAETAE_SIG_LEN;" "const HAETAE_SIG: Range<usize> = PUBKEYS_LEN + 1..PUBKEYS_LEN + 1 + HAETAE_SIG_LEN;"
mutant "error codes collide" $core kani:error_codes_distinct_and_nonzero \
    "            Error::QruovSignature => 25," "            Error::QruovSignature => 24,"

# lock_range
mutant "lock length not checked" $core kani:full_size_with_tail \
    "    if raw.len() != LOCK_LEN {" "    if raw.len() < LOCK_LEN {"
mutant "lock range off by 4" $core kani:full_size_lock_only \
    "    let start = raw.as_ptr() as usize - witness.as_ptr() as usize;" "    let start = raw.as_ptr() as usize - witness.as_ptr() as usize - 4;"

# SighashAll
mutant "length prefix of zeroed witness wrong" $core kani:zeroed_witness_equals_zeroed_copy \
    "        self.0.update(&(witness.len() as u64).to_le_bytes());
        self.0.update(&witness[..zeroed.start]);" "        self.0.update(&((witness.len() - (zeroed.end - zeroed.start)) as u64).to_le_bytes());
        self.0.update(&witness[..zeroed.start]);"
mutant "zeroed suffix dropped" $core kani:zeroed_witness_equals_zeroed_copy \
    "        self.0.update(&witness[zeroed.end..]);" "        let _ = &witness[zeroed.end..];"
mutant "zero chunk too short" $core kani:zeroed_witness_real_size \
    "            left -= n;" "            left -= n.max(left.min(257));"

# program_entry
mutant "extra input witnesses not hashed" $entry kani:entry_accepts_only_with_exact_sighash \
    "    hash_witnesses_from(&mut hasher, inputs_len, Source::Input)?;" "    let _ = inputs_len;"
mutant "other group witnesses not hashed" $entry kani:entry_accepts_only_with_exact_sighash \
    "    hash_witnesses_from(&mut hasher, 1, Source::GroupInput)?;" ""
mutant "extra witnesses start one late" $entry kani:entry_accepts_only_with_exact_sighash \
    "    hash_witnesses_from(&mut hasher, inputs_len, Source::Input)?;" "    hash_witnesses_from(&mut hasher, inputs_len + 1, Source::Input)?;"
mutant "witness syscall error ignored" $entry kani:entry_accepts_only_with_exact_sighash \
    "            Err(_) => return Err(ERROR_SYSCALL)," "            Err(_) => return Ok(()),"
mutant "missing first witness accepted" $entry kani:entry_exit_codes \
    "        Err(SysError::IndexOutOfBound) => return Err(ERROR_NO_WITNESS)," "        Err(SysError::IndexOutOfBound) => return Ok(()),"

# C glue and SHAKE
mutant "QR-UOV glue inverts the result" $qglue cbmc:qruov_glue_verify_contract \
    "    if (!qruov_verify(pk, pk + SEED_PK_LEN, m, mlen, sig_r, sig_s)) return -1;" "    if (qruov_verify(pk, pk + SEED_PK_LEN, m, mlen, sig_r, sig_s)) return -1;"
mutant "QR-UOV glue skips the s check" $qglue cbmc:qruov_glue_verify_contract \
    "    if (!load_fq_checked(sig_s, sig + SALT_LEN, SIG_S_COEFF_LEN)) return -1;" "    (void)load_fq_checked(sig_s, sig + SALT_LEN, SIG_S_COEFF_LEN);"
mutant "HAETAE glue drops the context" $hglue cbmc:haetae_glue_verify_contract \
    "    return crypto_sign_verify(sig, siglen, m, mlen, ctx, ctxlen, pk);" "    return crypto_sign_verify(sig, siglen, m, mlen, ctx, 0, pk);"
mutant "Keccak rotation constant" $shake cbmc:keccak_round_equals_fips202 \
    "    B40 = ROTL((A02 ^ D2), 62);" "    B40 = ROTL((A02 ^ D2), 61);"
mutant "Keccak round constant" $shake cbmc:round_constants_equal_fips202 \
    "0x0000000000008082ULL" "0x0000000000008083ULL"
mutant "SHAKE padding byte" $shake cbmc:sponge_shake256_mu \
    "0x1F" "0x06"
mutant "memchr off by one" $libc cbmc:riscv_memchr_correct \
    "    for (size_t i = 0; i < n; i++) {" "    for (size_t i = 0; i <= n; i++) {"

if [ "$count" -eq 0 ]; then
    echo "no mutant matched '$filter'" >&2
    exit 2
fi
exit $bad
