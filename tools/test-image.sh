#!/bin/sh
# Runs the conformance and hardening tests of one proxy folder against the REAL
# proxy of its built image: the Go test binaries are compiled on the runner for
# the image's architecture (static, no cgo) and started INSIDE a container of
# the image, as the image's own unprivileged user, read-only, no capability, no
# network. The tests start the proxy binary of that image (PODOS_PROXY_BIN).
#
#   tools/test-image.sh <proxy-dir> <amd64|arm64> <image> [<proxy-binary-in-image>]
#
# The proxy binary is the binary= line of <proxy-dir>/UPSTREAM (/usr/sbin/nginx,
# /usr/local/sbin/haproxy): the official binary copied into the FROM scratch
# image by the Dockerfile.
# Run from the repository root with Go and Docker. Fails when no test matching
# Conformance or Hardening ran (a misspelt name must not pass).
set -eu

dir=${1:?proxy dir}
arch=${2:?amd64 or arm64}
image=${3:?image}
# The proxy's program in the image: the folder's UPSTREAM line binary=, unless a
# fourth argument names it.
bin=${4:-}
if [ -z "${bin}" ]; then
  [ -f "${dir}/UPSTREAM" ] || { echo "test-image: ${dir}/UPSTREAM not found" >&2; exit 1; }
  bin=$(sed -n 's/^binary=//p' "${dir}/UPSTREAM" | head -n 1)
  case "${bin}" in
    /*) ;;
    *) echo "test-image: ${dir}/UPSTREAM has no binary=<absolute path> line" >&2; exit 1 ;;
  esac
fi
# The adapter the image ships (its entrypoint), named after the folder: the
# tests start THIS binary; the image has no Go to build another.
exe=/usr/local/bin/${dir}
run='Conformance|Hardening'
root=$(pwd)
out=$(mktemp -d)
# The image is FROM scratch with USER 101:101 (it brings no shell and no user
# file; the container runs the numeric user). That user must be able to enter
# the folder of the test binaries, which mktemp makes 0700.
chmod 755 "${out}"
trap 'rm -rf "${out}"' EXIT

pkgs=$(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' "./${dir}/...")
[ -n "${pkgs}" ] || { echo "test-image: no package with tests under ${dir}" >&2; exit 1; }
module=$(go list -m)
: > "${out}/log"
for pkg in ${pkgs}; do
  name=$(printf '%s' "${pkg}" | tr '/.' '__')
  rel=${pkg#"${module}"/}
  CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go test -c -o "${out}/${name}.test" "${pkg}"
  echo "== ${pkg} (${arch})"
  docker run --rm --platform "linux/${arch}" \
    --read-only --tmpfs /tmp:rw,mode=1777 --cap-drop ALL \
    --security-opt no-new-privileges --network none \
    --pids-limit 512 --memory 1g \
    -v "${out}:/t:ro" -v "${root}:/src:ro" -w "/src/${rel}" \
    -e "PODOS_PROXY_BIN=${bin}" -e "PODOS_PROXY_EXE=${exe}" \
    --entrypoint "/t/${name}.test" "${image}" \
    -test.run "${run}" -test.v -test.count=1 -test.timeout 10m > "${out}/one.log" 2>&1 || status=1
  cat "${out}/one.log"
  cat "${out}/one.log" >> "${out}/log"
done
[ "${status:-0}" -eq 0 ] || { echo "test-image: a test binary failed" >&2; exit 1; }
ran=$(grep -Ec '^ *--- PASS: .*(Conformance|Hardening)' "${out}/log" || true)
echo "test-image: ${ran} Conformance/Hardening test(s) passed on ${arch}"
[ "${ran}" -gt 0 ] || { echo "test-image: none ran" >&2; exit 1; }
