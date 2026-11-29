#!/bin/sh
# Installs the pinned Trivy release into a directory (default: $RUNNER_TEMP/bin
# or ./bin), after checking the tarball's SHA-256 against the pin below. Not a
# marketplace action: the binary and its checksum are the whole supply chain.
# To update: change TRIVY_VERSION and both sums from the release's
# trivy_<version>_checksums.txt, in one reviewed change.
set -eu

TRIVY_VERSION=0.76.2
SUM_AMD64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
SUM_ARM64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3

dest=${1:-${RUNNER_TEMP:-.}/bin}
case "$(uname -m)" in
  x86_64) arch=64bit sum=${SUM_AMD64} ;;
  aarch64 | arm64) arch=ARM64 sum=${SUM_ARM64} ;;
  *) echo "install-trivy: unsupported machine $(uname -m)" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
file="trivy_${TRIVY_VERSION}_Linux-${arch}.tar.gz"
curl -fsSL --retry 3 -o "${tmp}/${file}" \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${file}"
echo "${sum}  ${tmp}/${file}" | sha256sum -c - >&2
tar -xzf "${tmp}/${file}" -C "${tmp}" trivy
mkdir -p "${dest}"
install -m 0755 "${tmp}/trivy" "${dest}/trivy"
"${dest}/trivy" --version >&2
