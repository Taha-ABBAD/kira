#!/bin/sh
# Fetch the Tamarin KEM library of "Keeping Up with the KEMs" (Cremers, Dax,
# Medinger, CCS 2024) at the pinned commit into kemlib/. The upstream
# repository has no license file; the copy is for local analysis only.
set -eu
COMMIT=b62e0ad7594504bb0301b073e73ec62b3dccff00
TMP=$(mktemp -d)
git clone --quiet https://github.com/SymbolicKEMs/CaseStudiesKEM.git "$TMP/k"
git -C "$TMP/k" checkout --quiet "$COMMIT"
mkdir -p kemlib
cp "$TMP/k/KEMlibrary.splib" kemlib/KEMlibrary.splib
rm -rf "$TMP"
echo "kemlib/KEMlibrary.splib at $COMMIT"
