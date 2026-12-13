#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "PASS: $1"; }
fail() { FAIL=$((FAIL+1)); echo "FAIL: $1" >&2; }

FP="A09A92FC5015EE861A7098511999861C1636BA9B"
KEYID="1636BA9B"
SUBKEY_FPS=(  # any order: check_fprs ignores the order of subkeys
    "80C4E4373944EDEAAA6DCBCA7B312E22E6CDC12E"                         # Cv25519
    "8BE836ECC696F92C7536556FA61BE434B3F51C9F"                         # ML-KEM-768+X25519
    "21481439D97CF3ACC4F1FD1778605C98A0CA12C262A2654EC8C8CCE24FDC6D94" # ML-KEM-1024+X448, v5
)
V6_FP="C1E8235A94BE2427043C08EEF79F9481E44A587ACC5B0D2631BE34C3A8B949BC"
V6_SUBKEY_FPS=(
    "16F09DFA1C476DD789110246897EDABD229CFA62190F228E7049BB083A4E17A7" # authentication
    "0D9C2EB82917E7326E28ACAD94DF4589B950F15BC5F7DFB2142B06FFDBB5EE5B" # signing
    "8F09F4EC98C5206D9C36892A752354BF6EF6F5124519FDCCF5626D7B10A95F9F" # encryption
)

# --- Prerequisites ---
for bin in git gpg openssl python3; do
    command -v "$bin" >/dev/null 2>&1 || { fail "$bin not in PATH"; exit 1; }
done
python3 -I -c "import botan3" 2>/dev/null || { fail "python3-botan not installed"; exit 1; }
ok "git, gpg, openssl, python3 and python3-botan available"

# Use a throwaway GnuPG home, so that the user's keyring and gpg.conf play no part
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'rm -rf -- "$GNUPGHOME"' EXIT

# --- Submodules: initialized and at the recorded commits ---
if ! submodules=$(git submodule status --recursive); then
    fail "cannot read submodule status"; exit 1
elif bad=$(grep '^[-+U]' <<< "$submodules"); then
    fail "submodules not at their recorded commits (run git submodule update --init --recursive):"$'\n'"$bad"
    exit 1
fi
ok "submodules initialized at their recorded commits"

# --- Required files exist ---
for f in 1636BA9B.asc 1636BA9B.bin 1636BA9B.asc.slhdsa \
         C1E8235A94BE2427.asc C1E8235A94BE2427.asc.slhdsa verify_v6.py \
         slhdsa-2026.pem slhdsa-2026.pem.sig \
         archive/1636BA9B-compat.asc; do
    if [ -s "$f" ]; then
        ok "$f exists and non-empty"
    else
        fail "$f missing or empty"
    fi
done

# --- OpenPGP key and compat copy: primary key and subkeys ---
# Print the first line (the primary key) unchanged and sort the rest (the
# subkeys): the order of subkeys in a certificate carries no meaning, and
# GnuPG may write them in a different order when it re-signs or merges a key.
primary_then_sorted() {
    local first
    IFS= read -r first || return 1
    printf '%s\n' "$first"
    LC_ALL=C sort
}
check_fprs() {  # FILE DESCRIPTION PRIMARY_FINGERPRINT [SUBKEY_FINGERPRINT...]
    local file=$1 desc=$2 got
    shift 2
    if got=$(gpg --no-autostart --with-colons --with-subkey-fingerprint \
                 --import-options show-only --import "$file" 2>/dev/null \
             | awk -F: '/^fpr:/{print $10}' | primary_then_sorted) &&
       [ "$got" = "$(printf '%s\n' "$@" | primary_then_sorted)" ]; then
        ok "$file has $desc"
    else
        fail "$file does not have exactly $desc; got:"$'\n'"$got"
    fi
}
check_fprs 1636BA9B.asc "primary key $KEYID and its 3 encryption subkeys" "$FP" "${SUBKEY_FPS[@]}"
check_fprs archive/1636BA9B-compat.asc "primary key $KEYID and the Cv25519 subkey" "$FP" "${SUBKEY_FPS[0]}"

# --- Binary key matches armored key ---
if gpg --dearmor < 1636BA9B.asc 2>/dev/null | cmp -s - 1636BA9B.bin; then
    ok "1636BA9B.bin matches dearmored 1636BA9B.asc"
else
    fail "1636BA9B.bin does not match 1636BA9B.asc"
fi

# --- SLH-DSA public key: algorithm (also checks OpenSSL's SLH-DSA support) ---
slhdsa_text=$(openssl pkey -pubin -in slhdsa-2026.pem -noout -text 2>/dev/null) || true
if [[ "$slhdsa_text" == "SLH-DSA-SHAKE-256s Public-Key:"* ]]; then
    ok "slhdsa-2026.pem is an SLH-DSA-SHAKE-256s public key"
else
    fail "slhdsa-2026.pem is not an SLH-DSA-SHAKE-256s public key readable by OpenSSL"
fi

# --- GPG detached signature over the SLH-DSA public key ---
gpg --no-autostart --import 1636BA9B.asc 2>/dev/null || true
signer=$(gpg --no-autostart --status-fd 1 --verify slhdsa-2026.pem.sig slhdsa-2026.pem 2>/dev/null \
         | awk '/^\[GNUPG:\] VALIDSIG /{print $3}') || true
if [ "$signer" = "$FP" ]; then
    ok "slhdsa-2026.pem.sig valid GPG signature by $KEYID"
else
    fail "slhdsa-2026.pem.sig GPG verification failed (signer=$signer)"
fi

# --- SLH-DSA signatures over the OpenPGP keys ---
for signed_key in 1636BA9B.asc C1E8235A94BE2427.asc; do
    if bash slhdsa-cli/verify.sh -q -p slhdsa-2026.pem "${signed_key}.slhdsa"; then
        ok "SLH-DSA signature over $signed_key valid"
    else
        fail "SLH-DSA signature over $signed_key INVALID"
    fi
done

# --- OpenPGP v6 key: fingerprint, self-signatures, certification by 0x1636BA9B ---
if python3 -I verify_v6.py C1E8235A94BE2427.asc "$V6_FP" 1636BA9B.asc "$FP" \
    "${V6_SUBKEY_FPS[@]}"; then
    ok "C1E8235A94BE2427.asc verified, including certification by $KEYID"
else
    fail "C1E8235A94BE2427.asc verification failed"
fi

# --- Summary ---
echo
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
