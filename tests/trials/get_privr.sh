#!/usr/bin/env bash
# Puts the privr to try in trial/: a build of this commit, or the published
# release named by RELEASE_TAG once its checksum and attestation verify.
#
#   get_privr.sh <release target> [cargo build options]
set -euo pipefail
target=$1
shift
mkdir -p trial
if [ -z "${RELEASE_TAG:-}" ]; then
  cargo build --locked --bin privr --target-dir trial/build "$@"
  cp trial/build/*/privr trial/ 2>/dev/null || cp trial/build/*/privr.exe trial/
  exit
fi
mkdir trial/download
cd trial/download
gh release download "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" -p "privr-${RELEASE_TAG#v}-$target.*" -p SHA256SUMS
archive=$(ls ./*"$target"*)
archive=${archive#./}
grep -F "$archive" SHA256SUMS > wanted
if command -v sha256sum > /dev/null; then sha256sum -c wanted; else shasum -a 256 -c wanted; fi
gh attestation verify "$archive" --repo "$GITHUB_REPOSITORY"
case $archive in
  # Hosted Windows has no unzip.
  *.zip) python -m zipfile -e "$archive" . ;;
  *) tar -xzf "$archive" ;;
esac
find . -type f \( -name privr -o -name privr.exe \) -exec cp {} .. \;
cd ../..
trial/privr --version
