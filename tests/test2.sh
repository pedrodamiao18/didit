#!/usr/bin/env bash

cd "$(dirname "$0")/.." || exit 1


INPUT="${INPUT:-src/input.txt}"
TSA="${TSA:-http://localhost:8000/sign}"
export LEDGER_URL="${LEDGER_URL:-https://localhost:8443}"

export LEDGER_CERT="${LEDGER_CERT:-ledger/certs/ledger.crt}"
TSA_CERT="${TSA_CERT:-src/certs/tsa.crt}"

LEDGER_APP="${LEDGER_APP:-ledger/app.py}"
TSA_APP="${TSA_APP:-src/tsa.py}"
MAIN_APP="${MAIN_APP:-src/main.py}"
VALIDATE="${VALIDATE:-tests/validate.py}"

DIR=".test-tsa"
mkdir -p "$DIR"

PASS=0
FAIL=0

LEDGER_PID=""
TSA_PID=""

ok() {
    echo "  [OK] $1"
    PASS=$((PASS + 1))
}

bad() {
    echo "  [FAIL] $1"
    FAIL=$((FAIL + 1))
}

section() {
    echo
    echo "$1"
}

check() {
    local name=$1
    shift

    if "$@" >"$DIR/last.out" 2>&1; then
        ok "$name"
    else
        bad "$name"
        head -n 6 "$DIR/last.out" | sed 's/^/      /'
    fi
}

check_fail() {
    local name=$1
    shift

    if "$@" >"$DIR/last.out" 2>&1; then
        bad "$name (should have failed)"
    else
        ok "$name (failed as expected)"
    fi
}

send_req() {
    curl -s -o "$2" -w '%{http_code}' -H 'Content-Type: application/timestamp-query' --data-binary @"$1" "$TSA"
}


stop_proc() {
    local pid=$1

    [[ -n "$pid" ]] || return 0

    pkill -P "$pid" 2>/dev/null || true
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

cleanup() {
    echo
    echo "Stopping services..."

    stop_proc "$TSA_PID"
    stop_proc "$LEDGER_PID"
}

trap cleanup EXIT
trap 'exit 130' INT TERM


# 0. Check required files, certificates
section "0. Prerequisites"

for f in "$INPUT" "$LEDGER_CERT" "$TSA_CERT" "$LEDGER_APP" "$TSA_APP" "$MAIN_APP" "$VALIDATE"; do

    if [[ -f "$f" ]]; then
        ok "File exists: $f"
    else
        bad "File missing: $f"
    fi
done

if [[ $FAIL -ne 0 ]]; then
    echo "Fix the missing files before running the tests."
    exit 1
fi

check "TSA certificate has critical timeStamping EKU" \
    bash -c "openssl x509 -in '$TSA_CERT' -noout -ext extendedKeyUsage | tr -d '\n' | grep -qi 'critical.*Time Stamping'"

check "Ledger certificate has localhost and ledger SANs" \
    bash -c "openssl x509 -in '$LEDGER_CERT' -noout -ext subjectAltName | grep -q 'DNS:localhost' && openssl x509 -in '$LEDGER_CERT' -noout -ext subjectAltName | grep -q 'DNS:ledger'"


if curl -sk --max-time 2 -o /dev/null "$LEDGER_URL/"; then
    echo "Something is already responding at $LEDGER_URL. Stop it first."
    exit 1
fi

if curl -s --max-time 2 -o /dev/null "$TSA"; then
    echo "Something is already responding at $TSA. Stop it first."
    exit 1
fi




# 1. Start the Ledger and TSA services
section "1. Starting services"

python3 "$LEDGER_APP" >"$DIR/ledger.log" 2>&1 &
LEDGER_PID=$!

for _ in $(seq 1 20); do
    CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        --cacert "$LEDGER_CERT" \
        "$LEDGER_URL/dids/noneexistent" 2>/dev/null || true)

    [[ "$CODE" == "404" || "$CODE" == "200" ]] && break
    sleep 1
done

if [[ "$CODE" == "404" || "$CODE" == "200" ]]; then
    ok "Ledger responding over HTTPS"
else
    bad "Ledger failed to start (see $DIR/ledger.log)"
    exit 1
fi



python3 "$TSA_APP" >"$DIR/tsa.log" 2>&1 &
TSA_PID=$!

CODE=""

for _ in $(seq 1 20); do
    CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        "$TSA" 2>/dev/null || true)

    [[ "$CODE" == "405" || "$CODE" == "200" ]] && break
    sleep 1
done

if [[ "$CODE" == "405" || "$CODE" == "200" ]]; then
    ok "TSA responding at $TSA"
else
    bad "TSA failed to start (see $DIR/tsa.log)"
    exit 1
fi



# 2. Test RFC 3161 timestamp generation using SHA-256
section "2. TSA request using SHA-256"

openssl ts -query -data "$INPUT" -sha256 -cert -out "$DIR/req.tsq"

HTTP=$(send_req "$DIR/req.tsq" "$DIR/resp.tsr")

if [[ "$HTTP" == "200" ]]; then
    ok "TSA returned HTTP 200"
else
    bad "TSA returned HTTP $HTTP (expected 200)"
fi

openssl ts -reply -in "$DIR/resp.tsr" -text >"$DIR/resp.txt" 2>&1

grep -q "Status: Granted" "$DIR/resp.txt" && ok "Timestamp request granted" || bad "Timestamp request was not granted"

grep -q "Time stamp:" "$DIR/resp.txt" && ok "Timestamp present in response" || bad "Timestamp missing from response"

grep -qE "Hash Algorithm: sha256" "$DIR/resp.txt" && ok "SHA-256 message imprint" || bad "Expected SHA-256 message imprint"



# 3. Verify the timestamp token, document imprint and original request
section "3. Timestamp token verification"

check "OpenSSL verifies timestamp token and document" openssl ts -verify -data "$INPUT" -in "$DIR/resp.tsr" -CAfile "$TSA_CERT"

check "OpenSSL verifies original request (nonce and imprint)" openssl ts -verify -queryfile "$DIR/req.tsq" -in "$DIR/resp.tsr" -CAfile "$TSA_CERT"




# 4. Test RFC 3161 timestamp generation using SHA-512
section "4. TSA request using SHA-512"

openssl ts -query -data "$INPUT" -sha512 -cert -out "$DIR/req512.tsq"

HTTP=$(send_req "$DIR/req512.tsq" "$DIR/resp512.tsr")

if [[ "$HTTP" == "200" ]] && openssl ts -reply -in "$DIR/resp512.tsr" -text 2>&1 | grep -q "Status: Granted"; then

    ok "TSA accepts SHA-512"
    check "OpenSSL verifies SHA-512 timestamp token" openssl ts -verify -data "$INPUT" -in "$DIR/resp512.tsr" -CAfile "$TSA_CERT"
else
    bad "TSA did not accept SHA-512 (HTTP $HTTP)"
fi



# 5. Execute the complete signing and validation workflow
section "5. Real workflow: signing and validation"

APPDIR=$(dirname "$MAIN_APP")


if TSA_URL="$TSA" python3 "$MAIN_APP" >"$DIR/main.out" 2>&1; then

    ok "main.py executed successfully"

    check "Original digital signature verification" openssl dgst -sha256 -verify "$APPDIR/public_key.pem" -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:auto -signature "$APPDIR/signature.sig" "$INPUT"


    check "TSA token verification" openssl ts -verify -data "$APPDIR/signature.sig" -in "$APPDIR/token.der" -CAfile "$TSA_CERT"

    check "validate.py" env LEDGER_URL="$LEDGER_URL" python3 "$VALIDATE" "$INPUT" "$APPDIR/signature.sig" "$APPDIR/public_key.pem" "$APPDIR/token.der" "$TSA_CERT" "$LEDGER_CERT"


    cp "$INPUT" "$DIR/tampered_input.txt"
    echo "altered" >> "$DIR/tampered_input.txt"

    check_fail "validate.py rejects altered document" env LEDGER_URL="$LEDGER_URL" python3 "$VALIDATE" "$DIR/tampered_input.txt" "$APPDIR/signature.sig" "$APPDIR/public_key.pem" "$APPDIR/token.der" "$TSA_CERT" "$LEDGER_CERT"

    cp "$APPDIR/signature.sig" "$DIR/bad.sig"
    printf 'x' >> "$DIR/bad.sig"

    check_fail "validate.py rejects altered signature" env LEDGER_URL="$LEDGER_URL" python3 "$VALIDATE" "$INPUT" "$DIR/bad.sig" "$APPDIR/public_key.pem" "$APPDIR/token.der" "$TSA_CERT" "$LEDGER_CERT"

else
    bad "main.py execution failed"
    tail -n 8 "$DIR/main.out" | sed 's/^/      /'
fi



# 6. Ensure that document and timestamp tampering are detected
section "6. Negative tests"


cp "$INPUT" "$DIR/tampered.txt"
echo "altered" >> "$DIR/tampered.txt"

check_fail "OpenSSL rejects altered document" openssl ts -verify -data "$DIR/tampered.txt" -in "$DIR/resp.tsr" -CAfile "$TSA_CERT"

python3 - "$DIR/resp.tsr" "$DIR/bad.tsr" <<'PY'
import sys

data = bytearray(open(sys.argv[1], "rb").read())
data[-10] ^= 1

open(sys.argv[2], "wb").write(data)
PY

check_fail "OpenSSL detects timestamp token tampering" openssl ts -verify -data "$INPUT" -in "$DIR/bad.tsr" -CAfile "$TSA_CERT"


# 7. Ensure that the TSA handles Ledger unavailability
section "7. Ledger unavailable"

stop_proc "$LEDGER_PID"
LEDGER_PID=""

sleep 1

HTTP=$(send_req "$DIR/req.tsq" "$DIR/down.tsr")

if openssl ts -reply -in "$DIR/down.tsr" -text 2>&1 |
   grep -q "Status: Rejected"; then

    ok "TSA rejects request when Ledger is unavailable"
else
    bad "TSA did not return a valid Rejected response (HTTP $HTTP)"
fi



echo
echo "=============================="
echo " Tests passed: $PASS"
echo " Tests failed: $FAIL"
echo " Logs: $DIR/ledger.log $DIR/tsa.log"
echo "=============================="

[[ $FAIL -eq 0 ]]