#!/usr/bin/env bash
#
# Fetch the Ghidra Java source tree into orig_src/ (gitignored), pinned to the exact
# upstream commit PORT_MANIFEST.tsv was generated from.
#
# Pin choice (2026-11-29): NationalSecurityAgency/ghidra master @ 38a0378c (last commit
# before 2026-07-01). It is the only candidate checked whose *.java paths cover all 15,613
# manifest rows; Ghidra_12.2_build covers 15,592, Ghidra_12.1.2_build 15,240.
# Override with GHIDRA_SRC_REV=<rev> if the manifest is ever regenerated against a newer tree.
#
# orig_src is the parity reference for porting and Java-comparison tests. A plain build of
# ghidra-rs must not need it: runtime data the crate reads is vendored under ghidra-rs/data/.
#
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$REPO/orig_src"
REV="${GHIDRA_SRC_REV:-38a0378c682772ae921bfd2f189ad976e30cec93}"

if [ ! -d "$DEST/.git" ]; then
  # Blobless: history/trees only; blobs are fetched on checkout.
  git clone --filter=blob:none --no-checkout https://github.com/NationalSecurityAgency/ghidra.git "$DEST"
fi
git -C "$DEST" -c core.longpaths=true checkout -q "$REV"
echo "orig_src at $(git -C "$DEST" rev-parse --short HEAD)"
