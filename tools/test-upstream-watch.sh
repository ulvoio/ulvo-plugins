#!/bin/sh
# Tests tools/upstream-watch.sh against the saved answers in tools/testdata.
# No network. Run from the repository root: sh tools/test-upstream-watch.sh
#
# The fixture Dockerfile has the two pinned stages of the real
# proxy-nginx/Dockerfile: the Go build stage (golang@sha256, never watched) and
# "FROM nginx@sha256:... AS upstream" (the official image, no tag).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
script="${here}/upstream-watch.sh"
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
fail=0

D_OLD=sha256:ec0f7ecb1fbd84959ac114e65fb36074ffc97d4d51db0f18ee925162d889dcef
D_NEW=sha256:1111111111111111111111111111111111111111111111111111111111111111
D_PATCH=sha256:2222222222222222222222222222222222222222222222222222222222222222
D_GO=sha256:fb612b7831d53a89cbc0aaa7855b69ad7b0caf603715860cf538df854d047b84

# scenario NAME: a fresh copy of the folder and of the answers in ${tmp}/NAME.
# The fixture is on 1.30.6 with D_OLD; the answers say the newest stable is
# 1.30.8 with D_NEW.
scenario() {
  mkdir -p "${tmp}/$1"
  cp -R "${here}/testdata/fx" "${tmp}/$1/fx"
  mkdir -p "${tmp}/$1/proxy-nginx"
  cp "${here}/testdata/proxy-nginx/UPSTREAM" "${here}/testdata/proxy-nginx/Dockerfile" "${tmp}/$1/proxy-nginx/"
}

# on_version NAME VERSION DIGEST: the scenario's folder is on that release.
on_version() {
  printf 'version=%s\ndigest=%s\n' "$2" "$3" > "${tmp}/$1/proxy-nginx/UPSTREAM"
  sed "s/${D_OLD}/$3/" "${here}/testdata/proxy-nginx/Dockerfile" > "${tmp}/$1/proxy-nginx/Dockerfile"
}

# expect NAME KEY=VALUE...: runs check in the scenario and looks for every line.
expect() {
  name=$1
  shift
  out=$(WATCH_FIXTURES="${tmp}/${name}/fx" sh "${script}" check "${tmp}/${name}/proxy-nginx" 2>&1) || {
    echo "FAIL ${name}: the script failed: ${out}"
    fail=1
    return
  }
  for want in "$@"; do
    if ! printf '%s\n' "${out}" | grep -Fxq "${want}"; then
      echo "FAIL ${name}: missing '${want}' in:"
      printf '%s\n' "${out}"
      fail=1
      return
    fi
  done
  echo "ok   ${name}"
}

# A newer release (1.30.6 -> 1.30.8) and its image: update.
scenario update
expect update action=update version=1.30.8 "digest=${D_NEW}"

# The project has 1.30.8, its image does not exist yet: wait.
scenario wait
cp "${tmp}/wait/fx/manifest-404.txt" "${tmp}/wait/fx/manifest-1.30.8.txt"
expect wait action=wait

# Same release, same digest: nothing.
scenario current
on_version current 1.30.8 "${D_NEW}"
expect current action=none

# Same release, the image was rebuilt (a new digest): update.
scenario rebuilt
on_version rebuilt 1.30.8 "${D_OLD}"
expect rebuilt action=update version=1.30.8 "digest=${D_NEW}"

# A new stable line (1.32): reported only, never an update. The followed line
# has no newer release (no tag 1.30.9 in the registry).
scenario line
on_version line 1.30.8 "${D_NEW}"
cp "${tmp}/line/fx/nginx-download-newline.html" "${tmp}/line/fx/nginx-download.html"
expect line line=1.32 line_action=issue action=none

# A new line AND a newer patch of the followed line (the registry has 1.30.9):
# the line is reported and the followed line is still updated.
scenario line-patch
on_version line-patch 1.30.8 "${D_NEW}"
cp "${tmp}/line-patch/fx/nginx-download-newline.html" "${tmp}/line-patch/fx/nginx-download.html"
printf 'HTTP/2 200\ndocker-content-digest: %s\nstatus: 200\n' "${D_PATCH}" > "${tmp}/line-patch/fx/manifest-1.30.9.txt"
expect line-patch line=1.32 line_action=issue action=update version=1.30.9 "digest=${D_PATCH}"

# apply changes UPSTREAM and the "AS upstream" FROM line and nothing else: the
# golang line stays as it was.
scenario apply
sh "${script}" apply "${tmp}/apply/proxy-nginx" 1.30.8 "${D_NEW}"
want_up=$(printf 'version=1.30.8\ndigest=%s\nbinary=/usr/sbin/nginx\n' "${D_NEW}")
got_up=$(cat "${tmp}/apply/proxy-nginx/UPSTREAM")
want_df=$(sed "s/${D_OLD}/${D_NEW}/" "${here}/testdata/proxy-nginx/Dockerfile")
got_df=$(cat "${tmp}/apply/proxy-nginx/Dockerfile")
if [ "${got_up}" = "${want_up}" ] && [ "${got_df}" = "${want_df}" ]; then
  echo "ok   apply"
else
  echo "FAIL apply:"
  echo "${got_up}"
  echo "${got_df}"
  fail=1
fi
if grep -Fxq "FROM golang:1.26.0@${D_GO} AS build" "${tmp}/apply/proxy-nginx/Dockerfile" &&
  grep -Fxq "FROM nginx@${D_NEW} AS upstream" "${tmp}/apply/proxy-nginx/Dockerfile"; then
  echo "ok   the golang line is never changed"
else
  echo "FAIL the golang line changed, or the upstream line did not:"
  grep '^FROM' "${tmp}/apply/proxy-nginx/Dockerfile"
  fail=1
fi

# apply with a tagged upstream line keeps the tag's variant and moves its version.
scenario tagged
sed "s#^FROM nginx@#FROM nginx:1.30.6-bookworm@#" "${here}/testdata/proxy-nginx/Dockerfile" > "${tmp}/tagged/proxy-nginx/Dockerfile"
sh "${script}" apply "${tmp}/tagged/proxy-nginx" 1.30.8 "${D_NEW}"
if grep -Fxq "FROM nginx:1.30.8-bookworm@${D_NEW} AS upstream" "${tmp}/tagged/proxy-nginx/Dockerfile"; then
  echo "ok   apply with an optional tag"
else
  echo "FAIL apply with a tag:"
  grep '^FROM' "${tmp}/tagged/proxy-nginx/Dockerfile"
  fail=1
fi

# apply refuses a bad value.
if sh "${script}" apply "${tmp}/apply/proxy-nginx" '1.30.8; rm -rf /' "${D_NEW}" 2>/dev/null; then
  echo "FAIL apply accepted a bad version"
  fail=1
else
  echo "ok   apply refuses a bad version"
fi

# A Dockerfile without the "AS upstream" line is an error, not a guess.
scenario noupstream
sed 's/ AS upstream$//' "${here}/testdata/proxy-nginx/Dockerfile" > "${tmp}/noupstream/proxy-nginx/Dockerfile"
if WATCH_FIXTURES="${tmp}/noupstream/fx" sh "${script}" check "${tmp}/noupstream/proxy-nginx" >/dev/null 2>&1; then
  echo "FAIL check accepted a Dockerfile without the upstream stage"
  fail=1
else
  echo "ok   check refuses a Dockerfile without the upstream stage"
fi

# ---- HAProxy: the same checks against the saved answers of haproxy.org and the
# registry. The fixture folder is on 3.4.7; the answers say the newest 3.4 release
# is 3.4.10 (numeric order, not text order) and its image has D_HNEW.
D_HNEW=sha256:4444444444444444444444444444444444444444444444444444444444444444

hscenario() {
  mkdir -p "${tmp}/$1"
  cp -R "${here}/testdata/fx" "${tmp}/$1/fx"
  mkdir -p "${tmp}/$1/proxy-haproxy"
  cp "${here}/testdata/proxy-haproxy/UPSTREAM" "${here}/testdata/proxy-haproxy/Dockerfile" "${tmp}/$1/proxy-haproxy/"
}

hexpect() {
  name=$1
  shift
  out=$(WATCH_FIXTURES="${tmp}/${name}/fx" sh "${script}" check "${tmp}/${name}/proxy-haproxy" 2>&1) || {
    echo "FAIL ${name}: the script failed: ${out}"
    fail=1
    return
  }
  for want in "$@"; do
    if ! printf '%s\n' "${out}" | grep -Fxq "${want}"; then
      echo "FAIL ${name}: missing '${want}' in:"
      printf '%s\n' "${out}"
      fail=1
      return
    fi
  done
  echo "ok   ${name}"
}

hscenario haproxy-update
hexpect haproxy-update action=update version=3.4.10 "digest=${D_HNEW}" "followed=haproxy LTS 3.4"

# The project has 3.4.10, its image does not exist yet: wait.
hscenario haproxy-wait
rm "${tmp}/haproxy-wait/fx/manifest-3.4.10-alpine.txt"
hexpect haproxy-wait action=wait

# A new LTS line (3.6; 3.5 is not LTS): reported only, the followed line goes on.
hscenario haproxy-line
cp "${tmp}/haproxy-line/fx/haproxy-download-newline.html" "${tmp}/haproxy-line/fx/haproxy-download.html"
hexpect haproxy-line line=3.6 line_action=issue action=update version=3.4.10
# The 3.6/ folder exists but holds no 3.6.N release yet (in development): no line.
hscenario haproxy-devline
cp "${tmp}/haproxy-devline/fx/haproxy-download-newline.html" "${tmp}/haproxy-devline/fx/haproxy-download.html"
cp "${tmp}/haproxy-devline/fx/haproxy-src-3.6-dev.html" "${tmp}/haproxy-devline/fx/haproxy-src-3.6.html"
hexpect haproxy-devline action=update version=3.4.10
if WATCH_FIXTURES="${tmp}/haproxy-devline/fx" sh "${script}" check "${tmp}/haproxy-devline/proxy-haproxy" | grep -q '^line='; then
  echo "FAIL haproxy-devline: a line was reported for 3.6 without a release"
  fail=1
else
  echo "ok   haproxy: a line in development is not reported"
fi
# The same with no src page at all for 3.6 (404).
hscenario haproxy-nosrc
cp "${tmp}/haproxy-nosrc/fx/haproxy-download-newline.html" "${tmp}/haproxy-nosrc/fx/haproxy-download.html"
rm "${tmp}/haproxy-nosrc/fx/haproxy-src-3.6.html"
if WATCH_FIXTURES="${tmp}/haproxy-nosrc/fx" sh "${script}" check "${tmp}/haproxy-nosrc/proxy-haproxy" 2>/dev/null | grep -q '^line='; then
  echo "FAIL haproxy-nosrc: a line was reported for 3.6 without a src page"
  fail=1
else
  echo "ok   haproxy: a line without a src page is not reported"
fi
hscenario haproxy-noline
hexpect haproxy-noline action=update
if WATCH_FIXTURES="${tmp}/haproxy-noline/fx" sh "${script}" check "${tmp}/haproxy-noline/proxy-haproxy" | grep -q '^line='; then
  echo "FAIL haproxy-noline: a line was reported for 3.5 (not an LTS line)"
  fail=1
else
  echo "ok   haproxy: an odd line is not reported"
fi

# apply keeps the comment, the binary= line and the tag's variant.
hscenario haproxy-apply
sh "${script}" apply "${tmp}/haproxy-apply/proxy-haproxy" 3.4.10 "${D_HNEW}"
want_up=$(printf '# fixture\nversion=3.4.10\ndigest=%s\nbinary=/usr/local/sbin/haproxy\n' "${D_HNEW}")
got_up=$(cat "${tmp}/haproxy-apply/proxy-haproxy/UPSTREAM")
if [ "${got_up}" = "${want_up}" ] &&
  grep -Fxq "FROM haproxy:3.4.10-alpine@${D_HNEW} AS upstream" "${tmp}/haproxy-apply/proxy-haproxy/Dockerfile" &&
  grep -Fxq "FROM golang:1.26.0@${D_GO} AS build" "${tmp}/haproxy-apply/proxy-haproxy/Dockerfile"; then
  echo "ok   haproxy apply keeps binary= and the variant"
else
  echo "FAIL haproxy apply:"
  echo "${got_up}"
  grep '^FROM' "${tmp}/haproxy-apply/proxy-haproxy/Dockerfile"
  fail=1
fi

# The real UPSTREAM files of the repository carry an absolute binary= path.
for f in "${here}"/../proxy-*/UPSTREAM; do
  if sed -n 's/^binary=//p' "${f}" | head -n 1 | grep -Eq '^/[^ ]+$'; then
    echo "ok   $(basename "$(dirname "${f}")")/UPSTREAM has binary="
  else
    echo "FAIL ${f} has no binary=<absolute path>"
    fail=1
  fi
done

exit "${fail}"
