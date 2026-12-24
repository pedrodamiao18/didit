#!/bin/bash
set -euo pipefail

FILE="src/tsa.py"

echo "== 1. Criar pedido =="
openssl ts -query -data "$FILE" -sha256 -cert -out req.tsq
openssl ts -query -in req.tsq -text

echo "== 2. Enviar à TSA =="
curl -fsS -H 'Content-Type: application/timestamp-query' \
    --data-binary @req.tsq http://localhost:8000/sign -o resp.tsr

echo "== 3. Ver resposta =="
REPLY=$(openssl ts -reply -in resp.tsr -text)
echo "$REPLY"
if [[ $REPLY =~ did:project_ledger:([0-9a-f]{32}) ]]; then
    DID=${BASH_REMATCH[1]}
else
    echo "A resposta da TSA não contém o DID esperado." >&2
    exit 1
fi

echo "== 4. Verificar ficheiro errado (deve falhar) =="
if openssl ts -verify -data src/input.txt -in resp.tsr -CAfile src/certs/tsa.crt; then
    echo "A verificação aceitou o ficheiro errado." >&2
    exit 1
fi

echo "== 5. Verificar ficheiro certo (deve dar OK) =="
openssl ts -verify -data "$FILE" -in resp.tsr -CAfile src/certs/tsa.crt

echo "== 6. Consultar DID no ledger =="
curl -fsS --cacert ledger/certs/ledger.crt \
    "https://localhost:8443/dids/$DID" \
    | jq . | tee /dev/tty | jq -r '.didDocument.documentHash' > "$FILE.sha256"
echo

echo "== 7. Hash do ficheiro =="
sha256sum "$FILE" | cut -d' ' -f1 | diff - "$FILE.sha256"
