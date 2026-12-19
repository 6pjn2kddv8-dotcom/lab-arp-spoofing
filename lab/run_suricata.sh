#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v suricata >/dev/null || { echo "Installez Suricata : sudo apt install suricata jq"; exit 1; }
CONFIG="${SURICATA_CONFIG:-/etc/suricata/suricata.yaml}"
# Désactiver les checksums uniquement si les captures montrent un offloading.
CHECKSUM=()
if [[ "${IGNORE_CHECKSUMS:-0}" == 1 ]]; then CHECKSUM=(-k none); fi
mkdir -p "$ROOT/results/suricata"
sudo suricata -T -c "$CONFIG" -S "$ROOT/rules/lab.rules"
if [[ $# == 0 ]]; then set -- "$ROOT/../captures/"*.pcap; fi
for CAP in "$@"; do
  [[ -f "$CAP" ]] || { echo "Capture introuvable : $CAP"; exit 1; }
  NAME="$(basename "$CAP" .pcap)"
  OUT="$(mktemp -d "$ROOT/results/suricata/${NAME}.XXXXXX")"
  sudo suricata -c "$CONFIG" -S "$ROOT/rules/lab.rules" -r "$CAP" -l "$OUT" "${CHECKSUM[@]}"
  echo "Résultats : $OUT"
  sudo cat "$OUT/fast.log" || true
done
