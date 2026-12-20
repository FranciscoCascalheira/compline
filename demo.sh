#!/usr/bin/env bash
# Compline demo: the Annex VII technical file for Zigbee2MQTT 2.14.2 and what changed since 2.13.0,
# built from the evidence bundles in evidence/, and an inspector's questions answered from them.
# No network, no scanners and no model needed: model answers are replayed from demo/ask-cassette.json (D3, D17).
# Usage: bash demo.sh [OUT_DIR]      default OUT_DIR: demo/
set -euo pipefail
cd "$(dirname "$0")"
OUT=${1:-demo}
mkdir -p "$OUT"
step() { printf '\n== %s\n\n' "$*"; }

step "1. Evidence bundle: SBOM, vulnerabilities, CISA KEV and repository signals, hashed at scan time"
cat evidence/zigbee2mqtt-2.14.2/manifest.json

step "2. Interview: what the public documentation answers, and what is still to ask"
python3 compline.py interview --answers interview/answers-zigbee2mqtt.yaml

step "3. The Annex VII technical file, every claim tied to its evidence or its source"
python3 compline.py annex evidence/zigbee2mqtt-2.14.2 --answers interview/answers-zigbee2mqtt.yaml --out "$OUT/annex-vii-zigbee2mqtt-2.14.2.md"
sed -n '/^### 2(b)/,/^### 2(c)/p' "$OUT/annex-vii-zigbee2mqtt-2.14.2.md" | head -8

step "4. Next release: what changed between 2.13.0 and 2.14.2, the audit trail"
python3 compline.py diff evidence/zigbee2mqtt-2.13.0 evidence/zigbee2mqtt-2.14.2 --answers interview/answers-zigbee2mqtt.yaml --out "$OUT/diff-zigbee2mqtt-2.13.0-2.14.2.md"
grep '^## ' "$OUT/diff-zigbee2mqtt-2.13.0-2.14.2.md"

step "5. Tamper check: drop one finding from the evidence and the file is refused"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -r evidence/zigbee2mqtt-2.14.2 "$tmp/bundle"
python3 - "$tmp/bundle/grype.json.gz" <<'PY'
import gzip, json, sys
data = json.loads(gzip.decompress(open(sys.argv[1], 'rb').read()))
data['matches'] = data['matches'][1:]
open(sys.argv[1], 'wb').write(gzip.compress(json.dumps(data).encode()))
PY
if python3 compline.py annex "$tmp/bundle" --out "$tmp/annex.md"; then
  echo "FAIL: a changed bundle was accepted"
  exit 1
fi

step "6. An inspector asks; every sentence cites a record, and silence is an answer (model answers replayed, D17)"
E=evidence/zigbee2mqtt-2.14.2-code
for q in "Does the container image run the program as root?" "What is the support period of the product?" "Which notified body assessed the product?"; do
  printf '> %s\n' "$q"
  COMPLINE_REPLAY=demo/ask-cassette.json python3 compline.py ask $E "$q" --answers interview/answers-zigbee2mqtt.yaml --log "$tmp/session.jsonl"
  echo
done
python3 compline.py ask $E --answers interview/answers-zigbee2mqtt.yaml --why R367
echo
python3 compline.py ask --verify-log "$tmp/session.jsonl"
sed -i '1s/root/r00t/' "$tmp/session.jsonl"
if python3 compline.py ask --verify-log "$tmp/session.jsonl"; then
  echo "FAIL: an edited session log was accepted"
  exit 1
fi
python3 compline.py ask --render demo/ask-session.jsonl --out "$OUT/ask-session.md"
python3 compline.py ask --render demo/ask-session.jsonl --out "$OUT/ask-session.html"   # citations open their records; the browser re-checks the chain

printf '\nDemo finished in %s s. Files in %s/\n' "$SECONDS" "$OUT"
