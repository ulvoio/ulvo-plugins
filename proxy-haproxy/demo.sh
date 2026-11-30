#!/bin/bash
# On a test server, as root, from the root of podos-plugins (synced there):
# build the image with BuildKit into an OCI archive, unpack it into a bundle,
# make a network namespace with a veth, and run container_test.go against it.
# Needs buildkitd (BKSOCK), crun, skopeo, umoci, curl, openssl, go.
set -eu
OUT=${OUTDIR:-/root/out}; BK=${BKSOCK:-/run/bk.sock}; BIN=${BKBIN:-/usr/local/lib/podos/bin}
RUN=$(mktemp -d /root/demo.XXXXXX)   # a fresh folder per run; nothing is removed
mkdir -p "$OUT"
$BIN/buildctl --addr unix://$BK build --frontend dockerfile.v0 --local context=. --local dockerfile=proxy-haproxy \
  --opt filename=Dockerfile --output type=oci,dest=$RUN/proxy-haproxy.oci.tar >"$OUT/build.log" 2>&1
cp "$RUN/proxy-haproxy.oci.tar" "$OUT/proxy-haproxy.oci.tar"
python3 -I - "$RUN/proxy-haproxy.oci.tar" > "$OUT/digest.txt" <<'P'
import json,sys,tarfile
t=tarfile.open(sys.argv[1]); print(json.load(t.extractfile("index.json"))["manifests"][0]["digest"])
P
cat "$OUT/digest.txt"
skopeo copy oci-archive:$RUN/proxy-haproxy.oci.tar oci:$RUN/oci:latest >/dev/null
umoci unpack --image $RUN/oci:latest $RUN/bundle >/dev/null
ip netns del s15n 2>/dev/null || true; ip link del vh 2>/dev/null || true
ip netns add s15n; ip link add vh type veth peer name vc; ip link set vc netns s15n
ip addr add 10.99.0.1/24 dev vh; ip link set vh up
ip netns exec s15n ip addr add 10.99.0.2/24 dev vc; ip netns exec s15n ip link set vc up; ip netns exec s15n ip link set lo up
export PATH=$PATH:/usr/local/go/bin HOME=/root GOCACHE=/root/.cache/go
PODOS_BUNDLE=$RUN/bundle PODOS_NETNS=s15n HOSTIP=10.99.0.1 OUTDIR=$OUT \
  go test -tags containerdemo ./proxy-haproxy/ -run TestContainerDemo -count=1 -v >"$OUT/demo.log" 2>&1 || true
ip netns del s15n; ip link del vh 2>/dev/null || true
