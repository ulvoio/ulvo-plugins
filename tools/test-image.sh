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
# The proxy hands its request lines to the adapter as Unix datagrams, and the
# kernel queues at most net.unix.max_dgram_qlen of them; the rest the proxy
# drops (lines_lost). The core raises it to 2048 in the proxy's namespace
# (podos internal/network proxyrules.go); the new namespace of `--network
# none` has the kernel's default of 10, which a short stall of the adapter
# overruns (the HAProxy case access_mode_off_and_errors lost lines on amd64).
# The container gets the value the plugin gets in production.
qlen=2048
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
    --sysctl "net.unix.max_dgram_qlen=${qlen}" \
    --pids-limit 512 --memory 1g \
    -v "${out}:/t:ro" -v "${root}:/src:ro" -w "/src/${rel}" \
    -e "PODOS_PROXY_BIN=${bin}" -e "PODOS_PROXY_EXE=${exe}" \
    --entrypoint "/t/${name}.test" "${image}" \
    -test.run "${run}" -test.v -test.count=1 -test.timeout 20m > "${out}/one.log" 2>&1 || status=1
  cat "${out}/one.log"
  cat "${out}/one.log" >> "${out}/log"
done
[ "${status:-0}" -eq 0 ] || { echo "test-image: a test binary failed" >&2; exit 1; }
ran=$(grep -Ec '^ *--- PASS: .*(Conformance|Hardening)' "${out}/log" || true)
echo "test-image: ${ran} Conformance/Hardening test(s) passed on ${arch}"
[ "${ran}" -gt 0 ] || { echo "test-image: none ran" >&2; exit 1; }

# The fault cases (a failed auth write, lost counters, a throwing script) need
# the hooks of a test build; the image's adapter is a product build and has
# none, so above they skipped. They run here ONCE, against an adapter built
# with -tags podostest and started in the same container with the same proxy
# binary of the image. Each must pass, not skip: a plugin that lost its hooks
# fails here. The image itself is never built with the tag (the test
# TestHardeningNoFaultHooksInTheImage, run above, reads the adapter's build
# information).
hooks=${dir}-hooks
CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build -tags podostest -o "${out}/${hooks}" "./${dir}/cmd/${dir}"
faults='rules2_auth_write_fails rules2_in_flight_lost rules2_script_failure_closes rules2_secrets_never_logged'
pattern=$(printf '%s' "${faults}" | tr ' ' '|')
: > "${out}/log2"
for pkg in ${pkgs}; do
  name=$(printf '%s' "${pkg}" | tr '/.' '__')
  rel=${pkg#"${module}"/}
  echo "== ${pkg} (${arch}): the fault cases against a test build"
  docker run --rm --platform "linux/${arch}" \
    --read-only --tmpfs /tmp:rw,mode=1777 --cap-drop ALL \
    --security-opt no-new-privileges --network none \
    --sysctl "net.unix.max_dgram_qlen=${qlen}" \
    --pids-limit 512 --memory 1g \
    -v "${out}:/t:ro" -v "${root}:/src:ro" -w "/src/${rel}" \
    -e "PODOS_PROXY_BIN=${bin}" -e "PODOS_PROXY_EXE=/t/${hooks}" -e PODOS_EXPECT_HOOKS=1 \
    --entrypoint "/t/${name}.test" "${image}" \
    -test.run "Conformance/rules2/(${pattern})\$|HardeningNoFaultHooks" -test.v -test.count=1 -test.timeout 10m > "${out}/one.log" 2>&1 || status=1
  cat "${out}/one.log"
  cat "${out}/one.log" >> "${out}/log2"
done
[ "${status:-0}" -eq 0 ] || { echo "test-image: a fault case failed" >&2; exit 1; }
for c in ${faults}; do
  grep -Eq "^ *--- PASS: .*/${c} " "${out}/log2" || { echo "test-image: the fault case ${c} did not pass (skipped or missing)" >&2; exit 1; }
done
echo "test-image: the fault cases passed on ${arch}"
