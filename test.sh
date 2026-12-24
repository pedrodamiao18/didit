#!/bin/bash
set -x

FILE="src/Ex5.pdf"

echo "== 1. Criar pedido =="
openssl ts -query -data "$FILE" -sha256 -cert -out req.tsq
openssl ts -query -in req.tsq -text

echo "== 2. Enviar à TSA =="
curl -s -H 'Content-Type: application/timestamp-query' \
    --data-binary @req.tsq http://localhost:8000/sign -o resp.tsr

echo "== 3. Ver resposta =="
openssl ts -reply -in resp.tsr -text
DID=$(openssl ts -reply -in resp.tsr -text | grep -ao 'did:project_ledger:[0-9a-f]*' | cut -d: -f3)

echo "== 4. Verificar ficheiro errado (deve falhar) =="
openssl ts -verify -data src/input.txt -in resp.tsr -CAfile src/certs/tsa.crt

echo "== 5. Verificar ficheiro certo (deve dar OK) =="
openssl ts -verify -data "$FILE" -in resp.tsr -CAfile src/certs/tsa.crt

echo "== 6. Consultar DID no ledger =="
curl --cacert ledger/certs/ledger.crt "https://localhost:8443/dids/$DID"
echo

echo "== 7. Hash do ficheiro =="
sha256sum "$FILE"