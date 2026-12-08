#!/bin/sh
# Watches the proxy projects' newest followed release for one proxy folder.
#
#   upstream-watch.sh check <proxy-dir>
#       Read-only. Prints key=value lines, the last of them "action=":
#         none   UPSTREAM is current (same version, same image digest);
#         update version=, digest= are the new values (a newer release in the
#                followed line, or the same release with a rebuilt image);
#         wait   the project has a newer release but its official image for
#                it is not published yet; nothing to do today;
#       A new stable (nginx) or LTS (HAProxy) LINE is reported on the side with
#       line= and line_action=issue: a decision for the owner, never applied
#       here; the action is still about the line UPSTREAM is on.
#   upstream-watch.sh apply <proxy-dir> <version> <digest>
#       Rewrites <proxy-dir>/UPSTREAM and the version and digest in the
#       "AS upstream" FROM line of <proxy-dir>/Dockerfile. Values are checked
#       before use. Other FROM lines (the Go build stage) are never touched.
#
# The proxy folder holds:
#   UPSTREAM    version=1.30.8 and digest=sha256:... (the digest of the image
#               INDEX of the official image's tag for that version), and
#               binary=<the proxy's program in the plugin image>, read by
#               tools/test-image.sh. apply changes the first two lines only;
#               comments and binary= stay.
#   Dockerfile  one line of the official image, by digest, ending "AS upstream":
#               FROM nginx@sha256:... AS upstream
#               A tag is optional (nginx:1.30.8@sha256:...); its text after the
#               version (the variant) is kept. The newest version of the line
#               comes from nginx.org (stable) and, when nginx.org names a newer
#               line, from probing docker.io/library/nginx:<next patch> until a
#               404. The version behind a digest is not read from the image: it
#               is UPSTREAM's version=, and the digest of that tag is asked of
#               the registry (Docker-Content-Digest), so a rebuilt image of the
#               same version shows as a changed digest.
#
# Which project: the folder name (proxy-nginx, proxy-haproxy).
#
# Tests and the Mac: WATCH_FIXTURES=<dir> reads saved answers from files
# instead of the network (names in fetch calls below). No token is used: the
# project's pages and the registry's anonymous pull token only.
set -eu

die() {
  echo "upstream-watch: $*" >&2
  exit 1
}

# fetch NAME URL: the body of a page, or the saved file NAME.
fetch() {
  if [ -n "${WATCH_FIXTURES:-}" ]; then
    cat "${WATCH_FIXTURES}/$1"
  else
    curl -fsS --retry 3 --max-time 30 "$2"
  fi
}

# fetch_head NAME URL AUTH: the response headers of a HEAD request, or the saved
# file NAME. Empty output when the answer is 404 (no such tag).
fetch_head() {
  if [ -n "${WATCH_FIXTURES:-}" ]; then
    # A tag without a saved answer does not exist (404).
    cat "${WATCH_FIXTURES}/$1" 2>/dev/null || printf 'HTTP/2 404\nstatus: 404\n'
  else
    curl -sSI --retry 3 --max-time 30 -w 'status: %{http_code}\n' \
      -H "Authorization: Bearer $3" \
      -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
      "$2"
  fi
}

valid_version() { printf '%s' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; }
valid_digest() { printf '%s' "$1" | grep -Eq '^sha256:[0-9a-f]{64}$'; }
minor_of() { printf '%s' "$1" | cut -d. -f1,2; }
# newer A B: true when version A is higher than B.
newer() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" = "$1" ]; }

upstream_value() { sed -n "s/^$2=//p" "$1/UPSTREAM" | head -n 1; }

# The image reference of the Dockerfile's FROM line: repository (as the
# registry names it), the tag's variant after the version, and the version.
#
# The Dockerfile has more than one pinned FROM (the Go build stage, golang@sha256,
# is one). The watched one is the stage named "upstream", on one line:
#   FROM nginx@sha256:<64 hex> AS upstream          (no tag: the digest rules)
#   FROM nginx:1.30.8@sha256:<64 hex> AS upstream   (a tag is allowed; kept)
# Any other FROM line is never read and never changed.
UPSTREAM_FROM='^FROM +[^ ]+@sha256:[0-9a-f]{64} +[Aa][Ss] +upstream *$'
from_line() { grep -E "${UPSTREAM_FROM}" "$1/Dockerfile" | head -n 1; }

# probe_patch REPO VARIANT VERSION TOKEN: the highest patch release of VERSION's
# line that the registry has a tag for, found by asking for the next patch
# until the registry answers 404 (at most 30). Prints VERSION when there is none.
# Used when the project's page names a newer LINE: the page then does not say
# what the followed line's own newest release is.
probe_patch() {
  p_repo=$1 p_variant=$2 p_ver=$3 p_token=$4
  p_n=0
  while [ "${p_n}" -lt 30 ]; do
    p_next="$(minor_of "${p_ver}").$(( $(printf '%s' "${p_ver}" | cut -d. -f3) + 1 ))"
    p_head=$(fetch_head "manifest-${p_next}${p_variant}.txt" \
      "https://registry-1.docker.io/v2/${p_repo}/manifests/${p_next}${p_variant}" "${p_token}" | tr -d '\r')
    printf '%s\n' "${p_head}" | grep -Eq '^(status: 200|HTTP/[0-9.]+ 200)' || break
    p_ver=${p_next}
    p_n=$((p_n + 1))
  done
  printf '%s\n' "${p_ver}"
}

# The newest release of the followed line, from the project's own pages.
newest_nginx() {
  fetch nginx-download.html https://nginx.org/en/download.html | tr '<' '\n' |
    awk '/Stable version/ { f = 1 }
         f && match($0, /nginx-[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz/) { print substr($0, RSTART + 6, RLENGTH - 13); exit }'
}

# HAProxy: the newest release inside the line we follow (cur_line), and the
# newest LTS line (even minor, since 2.0) that has a release.
newest_haproxy_in() {
  fetch "haproxy-src-$1.html" "https://www.haproxy.org/download/$1/src/" |
    grep -Eo "haproxy-$1\.[0-9]+\.tar\.gz" | sed -e 's/^haproxy-//' -e 's/\.tar\.gz$//' |
    sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1
}
# A line's folder appears while it is still in development (3.6/ with no
# 3.6.N tarball): newest first, the first even line with a release wins.
newest_haproxy_line() {
  for l in $(fetch haproxy-download.html https://www.haproxy.org/download/ |
    grep -Eo 'href="[0-9]+\.[0-9]+/"' | grep -Eo '[0-9]+\.[0-9]+' |
    awk -F. '$2 % 2 == 0' | sort -t. -k1,1nr -k2,2nr); do
    if valid_version "$(newest_haproxy_in "${l}" 2>/dev/null || true)"; then
      echo "${l}"
      return
    fi
  done
}

check() {
  dir=$1
  [ -f "${dir}/UPSTREAM" ] || die "${dir}/UPSTREAM not found"
  [ -f "${dir}/Dockerfile" ] || die "${dir}/Dockerfile not found"
  cur_ver=$(upstream_value "${dir}" version)
  cur_dig=$(upstream_value "${dir}" digest)
  valid_version "${cur_ver}" || die "UPSTREAM has no valid version="
  valid_digest "${cur_dig}" || die "UPSTREAM has no valid digest="

  from=$(from_line "${dir}")
  [ -n "${from}" ] || die "no 'FROM <image>@sha256:' line in ${dir}/Dockerfile"
  ref=$(printf '%s' "${from}" | awk '{ print $2 }' | sed 's/@sha256:.*//')
  repo=${ref%%:*}
  variant=""
  case "${ref}" in
    *:*)
      # A tag is optional. When there is one it starts with the version; the
      # rest of it (the variant) is kept.
      tag=${ref#*:}
      case "${tag}" in "${cur_ver}"*) ;; *) die "the Dockerfile's tag '${tag}' does not start with the version ${cur_ver}" ;; esac
      variant=${tag#"${cur_ver}"}
      ;;
  esac
  repo=${repo#docker.io/}
  case "${repo}" in */*) ;; *) repo="library/${repo}" ;; esac
  dockerfile_dig=$(printf '%s' "${from}" | sed -n 's/.*@\(sha256:[0-9a-f]*\).*/\1/p')
  [ "${dockerfile_dig}" = "${cur_dig}" ] || die "UPSTREAM digest and the Dockerfile's digest differ"

  case "$(basename "${dir}")" in
    proxy-nginx)
      [ "${repo}" = library/nginx ] || die "proxy-nginx must be built from the official nginx image, not ${repo}"
      new_ver=$(newest_nginx)
      valid_version "${new_ver}" || die "could not read the stable version from nginx.org"
      echo "followed=nginx stable"
      newest_line=$(minor_of "${new_ver}")
      ;;
    proxy-haproxy)
      cur_line=$(minor_of "${cur_ver}")
      new_ver=$(newest_haproxy_in "${cur_line}")
      valid_version "${new_ver}" || die "could not read the newest ${cur_line} release from haproxy.org"
      echo "followed=haproxy LTS ${cur_line}"
      newest_line=$(newest_haproxy_line)
      ;;
    *) die "unknown proxy folder $(basename "${dir}")" ;;
  esac
  echo "current_version=${cur_ver}"
  echo "current_digest=${cur_dig}"
  echo "newest_version=${new_ver}"

  # A new line is a decision; say it, and carry on with the followed line.
  cur_line=$(minor_of "${cur_ver}")
  if [ -n "${newest_line}" ] && [ "${newest_line}" != "${cur_line}" ] &&
    newer "${newest_line}.0" "${cur_line}.0"; then
    # Only reported (the workflow opens an issue); the line we follow goes on.
    echo "line=${newest_line}"
    echo "line_action=issue"
    new_line_seen=1
  fi

  # The official image for that release: its digest from the registry.
  token=$(fetch hub-token.json "https://auth.docker.io/token?service=registry.docker.io&scope=repository:${repo}:pull" |
    sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
  [ -n "${token}" ] || die "no registry pull token"

  # nginx.org lists only the newest stable, which is the new line's release:
  # the followed line's own newest release comes from the registry's tags.
  if [ "${new_line_seen:-0}" = 1 ] && [ "$(basename "${dir}")" = proxy-nginx ]; then
    new_ver=$(probe_patch "${repo}" "${variant}" "${cur_ver}" "${token}")
    echo "newest_in_followed_line=${new_ver}"
  fi
  # Never go backwards, and never to another line here.
  if [ "$(minor_of "${new_ver}")" != "${cur_line}" ] || newer "${cur_ver}" "${new_ver}"; then
    echo "action=none"
    return 0
  fi
  head=$(fetch_head "manifest-${new_ver}${variant}.txt" \
    "https://registry-1.docker.io/v2/${repo}/manifests/${new_ver}${variant}" "${token}" | tr -d '\r')
  status=$(printf '%s\n' "${head}" | sed -n 's/^status: //p' | head -n 1)
  [ -n "${status}" ] || status=$(printf '%s\n' "${head}" | sed -n 's#^HTTP/[0-9.]* \([0-9]*\).*#\1#p' | head -n 1)
  case "${status}" in
    200) ;;
    404)
      echo "reason=the project has ${new_ver} but ${repo}:${new_ver}${variant} is not published yet"
      echo "action=wait"
      return 0
      ;;
    *) die "registry answered '${status}' for ${repo}:${new_ver}${variant}" ;;
  esac
  new_dig=$(printf '%s\n' "${head}" | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: *//p' | head -n 1)
  valid_digest "${new_dig}" || die "no valid digest in the registry's answer"
  echo "newest_digest=${new_dig}"
  if [ "${new_ver}" = "${cur_ver}" ] && [ "${new_dig}" = "${cur_dig}" ]; then
    echo "action=none"
    return 0
  fi
  echo "version=${new_ver}"
  echo "digest=${new_dig}"
  echo "action=update"
}

apply() {
  dir=$1 ver=$2 dig=$3
  valid_version "${ver}" || die "bad version"
  valid_digest "${dig}" || die "bad digest"
  if [ ! -f "${dir}/UPSTREAM" ] || [ ! -f "${dir}/Dockerfile" ]; then
    die "${dir} has no UPSTREAM or Dockerfile"
  fi
  old=$(upstream_value "${dir}" version)
  valid_version "${old}" || die "UPSTREAM has no valid version="
  tmp=$(mktemp -d)
  trap 'rm -rf "${tmp}"' EXIT
  # The comment lines and the binary= line stay as they are; only version= and
  # digest= change.
  sed -e "s/^version=.*/version=${ver}/" -e "s/^digest=.*/digest=${dig}/" \
    "${dir}/UPSTREAM" > "${tmp}/UPSTREAM"
  [ "$(grep -c "^version=${ver}\$" "${tmp}/UPSTREAM")" = 1 ] || die "UPSTREAM has not exactly one version= line"
  [ "$(grep -c "^digest=${dig}\$" "${tmp}/UPSTREAM")" = 1 ] || die "UPSTREAM has not exactly one digest= line"
  # Only the FROM line of the stage "upstream" changes (the version in its tag,
  # when it has one, and the digest). The Go build stage's FROM is never touched.
  sed -E "/${UPSTREAM_FROM}/ { s/:${old}/:${ver}/; s/@sha256:[0-9a-f]{64}/@${dig}/; }" \
    "${dir}/Dockerfile" > "${tmp}/Dockerfile"
  [ "$(grep -Ec "${UPSTREAM_FROM}" "${dir}/Dockerfile")" = 1 ] || die "the Dockerfile must have exactly one 'FROM ...@sha256:... AS upstream' line"
  [ "$(grep -c "@${dig}" "${tmp}/Dockerfile")" = 1 ] || die "the Dockerfile's FROM line was not changed"
  [ "$(grep -E "${UPSTREAM_FROM}" "${tmp}/Dockerfile" | grep -c "@${dig}")" = 1 ] || die "the upstream FROM line was not changed"
  cat "${tmp}/UPSTREAM" > "${dir}/UPSTREAM"
  cat "${tmp}/Dockerfile" > "${dir}/Dockerfile"
}

case "${1:-}" in
  check) [ $# -eq 2 ] || die "usage: check <proxy-dir>"; check "${2%/}" ;;
  apply) [ $# -eq 4 ] || die "usage: apply <proxy-dir> <version> <digest>"; apply "${2%/}" "$3" "$4" ;;
  *) die "usage: upstream-watch.sh check <proxy-dir> | apply <proxy-dir> <version> <digest>" ;;
esac
