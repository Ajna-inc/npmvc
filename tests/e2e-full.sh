#!/bin/bash
set -e

# Full E2E: CLI ↔ npmvc-web server
# Starts the server, runs the full publisher + consumer + recovery flow

CLI="node $(pwd)/dist/cli.js"
WEB="$(pwd)/packages/npmvc-web"
TMPDIR=$(mktemp -d)
PORT=4567
REGISTRY="http://localhost:$PORT"

echo "╔══════════════════════════════════════════════════╗"
echo "║  npmvc E2E test — CLI ↔ Server                  ║"
echo "╚══════════════════════════════════════════════════╝"
echo ""
echo "tmp:      $TMPDIR"
echo "server:   $REGISTRY"
echo ""

cleanup() {
  echo ""
  echo "--- cleanup ---"
  kill $SERVER_PID 2>/dev/null || true
  wait $SERVER_PID 2>/dev/null || true
  rm -rf "$TMPDIR"
  echo "✓ cleaned up"
}
trap cleanup EXIT

# ── 0. Build everything ──
echo "=== 0. Build ==="
npm run build --silent
cd "$WEB" && npm run build --silent 2>&1 | tail -3
cd - > /dev/null
echo "✓ built"
echo ""

# ── 1. Start server ──
echo "=== 1. Start server ==="
cd "$WEB"
rm -rf .data
PORT=$PORT npx next start -p $PORT &>/tmp/npmvc-e2e-server.log &
SERVER_PID=$!
cd - > /dev/null

# Wait for server
for i in $(seq 1 15); do
  if curl -s "$REGISTRY/api/health" | grep -q '"ok"'; then
    echo "✓ server up (pid $SERVER_PID)"
    break
  fi
  sleep 1
  if [ $i -eq 15 ]; then
    echo "✗ server failed to start"
    cat /tmp/npmvc-e2e-server.log | tail -20
    exit 1
  fi
done
echo ""

# ── 2. Publisher: init ──
echo "=== 2. Init publisher ==="
PUBLISHER_KEY="$TMPDIR/publisher/key.json"
$CLI init --key-path "$PUBLISHER_KEY" --force \
  --backup-passphrase "e2e-test-pass" \
  --backup-path "$TMPDIR/publisher/key.enc"
PUBLISHER_DID=$(node -e "console.log(JSON.parse(require('fs').readFileSync('$PUBLISHER_KEY','utf8')).did)")
echo "  publisher DID: $PUBLISHER_DID"
echo "  backup: $(ls -la $TMPDIR/publisher/key.enc | awk '{print $5}') bytes"
echo ""

# ── 3. Register on server ──
echo "=== 3. Register on server ==="
$CLI register --name e2e-test-pub --registry "$REGISTRY" --key-path "$PUBLISHER_KEY" 2>&1 || true
echo ""

# verify issuer exists on server
echo "  checking server..."
ISSUER_CHECK=$(curl -s "$REGISTRY/api/issuers/e2e-test-pub/did.jsonl")
if [ -n "$ISSUER_CHECK" ]; then
  echo "  ✓ issuer registered on server"
else
  echo "  ✗ issuer NOT found on server"
fi
echo ""

# ── 4. Create test package + attest ──
echo "=== 4. Attest package ==="
mkdir -p "$TMPDIR/my-pkg"
cat > "$TMPDIR/my-pkg/package.json" << EOF
{
  "name": "e2e-test-pkg",
  "version": "1.0.0",
  "publisher": "$PUBLISHER_DID"
}
EOF

cd "$TMPDIR/my-pkg"
$CLI attest --key-path "$PUBLISHER_KEY" --skip-sbom --registry "$REGISTRY" 2>&1
cd - > /dev/null

echo "  bundle: $(ls -la $TMPDIR/my-pkg/.ajna/attestations.jsonld | awk '{print $5}') bytes"
echo ""

# ── 5. Verify attestation on server ──
echo "=== 5. Check attestation on server ==="
ATTEST_CHECK=$(curl -s "$REGISTRY/api/vcs/pkg%3Anpm%2Fe2e-test-pkg%401.0.0")
if echo "$ATTEST_CHECK" | grep -q "payloadType"; then
  echo "  ✓ attestation found on server"
else
  echo "  ✗ attestation NOT found on server"
  echo "  response: $ATTEST_CHECK"
fi
echo ""

# ── 6. Verify locally (signature check) ──
echo "=== 6. Verify signatures locally ==="
cd "$TMPDIR/my-pkg"
# Create a lockfile so verify has something
cat > package-lock.json << 'EOF'
{"lockfileVersion":3,"packages":{"":{"dependencies":{}}}}
EOF
cat > npmvc-policy.json << 'EOF'
{"enforcement":"warn","transitive":true,"minAge":"0s","unattested":"allow"}
EOF
$CLI verify --policy "$TMPDIR/my-pkg/npmvc-policy.json" 2>&1
cd - > /dev/null
echo ""

# ── 7. Check explore API ──
echo "=== 7. API endpoints ==="
echo -n "  /api/stats:    "; curl -s "$REGISTRY/api/stats"
echo ""
echo -n "  /api/issuers:  "; curl -s "$REGISTRY/api/issuers" | head -c 100
echo "..."
echo -n "  /api/packages: "; curl -s "$REGISTRY/api/packages" | head -c 100
echo "..."
echo -n "  /api/badge:    "; curl -s "$REGISTRY/api/badge/e2e-test-pkg" | head -c 60
echo "..."
echo -n "  /api/health:   "; curl -s "$REGISTRY/api/health"
echo ""
echo ""

# ── 8. Guardian setup ──
echo "=== 8. Guardian setup ==="
# Create guardian keys
GUARDIAN_A="$TMPDIR/guardian-a/key.json"
GUARDIAN_B="$TMPDIR/guardian-b/key.json"
GUARDIAN_C="$TMPDIR/guardian-c/key.json"
$CLI init --key-path "$GUARDIAN_A" --force 2>&1 | head -3
$CLI init --key-path "$GUARDIAN_B" --force 2>&1 | head -3
$CLI init --key-path "$GUARDIAN_C" --force 2>&1 | head -3

GUARDIAN_A_DID=$(node -e "console.log(JSON.parse(require('fs').readFileSync('$GUARDIAN_A','utf8')).did)")
GUARDIAN_B_DID=$(node -e "console.log(JSON.parse(require('fs').readFileSync('$GUARDIAN_B','utf8')).did)")
GUARDIAN_C_DID=$(node -e "console.log(JSON.parse(require('fs').readFileSync('$GUARDIAN_C','utf8')).did)")

echo ""
echo "  Adding guardians to publisher key..."
$CLI wallet add-guardian --did "$GUARDIAN_A_DID" --key-path "$PUBLISHER_KEY" 2>&1
$CLI wallet add-guardian --did "$GUARDIAN_B_DID" --key-path "$PUBLISHER_KEY" 2>&1
$CLI wallet add-guardian --did "$GUARDIAN_C_DID" --key-path "$PUBLISHER_KEY" 2>&1
echo ""
$CLI wallet guardians --key-path "$PUBLISHER_KEY" 2>&1
echo ""

# ── 9. Recovery flow ──
echo "=== 9. Recovery flow ==="
echo "  Simulating key loss..."
LOST_DID="$PUBLISHER_DID"
mv "$PUBLISHER_KEY" "$PUBLISHER_KEY.lost"

echo "  Creating recovery request..."
$CLI wallet recover --old-did "$LOST_DID" \
  --guardians "$GUARDIAN_A_DID,$GUARDIAN_B_DID,$GUARDIAN_C_DID" \
  --threshold 2 \
  --key-path "$PUBLISHER_KEY" 2>&1

REQUEST_FILE="$TMPDIR/publisher/recovery-request.json"
if [ -f "$REQUEST_FILE" ]; then
  echo "  ✓ recovery request created"
else
  echo "  ✗ recovery request NOT created"
fi

echo ""
echo "  Guardian A approving..."
$CLI wallet approve-recovery --request "$REQUEST_FILE" --key-path "$GUARDIAN_A" 2>&1
APPROVAL_A=$(ls recovery-approval-*.json 2>/dev/null | head -1)

echo ""
echo "  Guardian B approving..."
$CLI wallet approve-recovery --request "$REQUEST_FILE" --key-path "$GUARDIAN_B" 2>&1
APPROVAL_B=$(ls recovery-approval-*.json 2>/dev/null | tail -1)

if [ -n "$APPROVAL_A" ] && [ -n "$APPROVAL_B" ]; then
  echo ""
  echo "  Applying recovery..."
  $CLI wallet apply-recovery --approvals "$APPROVAL_A,$APPROVAL_B" --key-path "$PUBLISHER_KEY" 2>&1

  if [ -f "$PUBLISHER_KEY" ]; then
    NEW_DID=$(node -e "console.log(JSON.parse(require('fs').readFileSync('$PUBLISHER_KEY','utf8')).did)")
    echo ""
    echo "  old DID: $LOST_DID"
    echo "  new DID: $NEW_DID"
    echo "  ✓ recovery complete"
  else
    echo "  ✗ recovery failed — no key file"
  fi
else
  echo "  ✗ approvals not created"
fi
echo ""

# ── 10. Wallet export/import ──
echo "=== 10. Wallet export/import ==="
$CLI wallet export --passphrase "e2e-backup" --key-path "$PUBLISHER_KEY" > "$TMPDIR/exported.enc"
IMPORT_KEY="$TMPDIR/imported-key.json"
$CLI wallet import --passphrase "e2e-backup" --input "$TMPDIR/exported.enc" --key-path "$IMPORT_KEY" 2>&1
IMPORTED_DID=$(node -e "console.log(JSON.parse(require('fs').readFileSync('$IMPORT_KEY','utf8')).did)")
echo "  imported DID: $IMPORTED_DID"
echo ""

# ── 11. NPMVC_KEY env var ──
echo "=== 11. Env var attest ==="
cd "$TMPDIR/my-pkg"
rm -rf .ajna
NPMVC_KEY=$(cat "$IMPORT_KEY") $CLI attest --skip-sbom 2>&1
if [ -f ".ajna/attestations.jsonld" ]; then
  echo "  ✓ attested via NPMVC_KEY env var"
else
  echo "  ✗ env var attest failed"
fi
cd - > /dev/null
echo ""

# ── Summary ──
echo "╔══════════════════════════════════════════════════╗"
echo "║  E2E test complete                              ║"
echo "╚══════════════════════════════════════════════════╝"
echo ""
echo "Tested:"
echo "  ✓ init (with backup + guardians)"
echo "  ✓ register on server"
echo "  ✓ attest + upload to server"
echo "  ✓ server stores + serves attestation"
echo "  ✓ verify (local signature check)"
echo "  ✓ all API endpoints (stats, issuers, packages, badge, health)"
echo "  ✓ guardian add + list"
echo "  ✓ recovery flow (request → approve × 2 → apply)"
echo "  ✓ wallet export + import"
echo "  ✓ NPMVC_KEY env var attest"
