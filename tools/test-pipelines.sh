#!/bin/sh
# Guard: every plugin folder (a folder with a Dockerfile) has its own pipeline,
# .github/workflows/<folder>.yml, which
#   - passes `plugin: <folder>` to the reusable proxy-image.yml, and
#   - lists '<folder>/**' under paths: (for push and for pull_request).
# A new plugin needs its caller file (copy proxy-nginx.yml); this fails with the
# reason until it has one. Run from the repository root:
#   sh tools/test-pipelines.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${here}/.." && pwd)
fail=0
seen=0

for dockerfile in "${root}"/*/Dockerfile; do
  [ -f "${dockerfile}" ] || continue
  folder=$(basename "$(dirname "${dockerfile}")")
  # template/ is a starting point to copy, not a plugin that is published.
  [ "${folder}" = template ] && continue
  seen=$((seen + 1))
  wf="${root}/.github/workflows/${folder}.yml"
  if [ ! -f "${wf}" ]; then
    echo "FAIL ${folder}: it has a Dockerfile but no .github/workflows/${folder}.yml (copy proxy-nginx.yml and change the name, the paths and plugin:)"
    fail=1
    continue
  fi
  if ! grep -Eq "^[[:space:]]+plugin:[[:space:]]+${folder}[[:space:]]*$" "${wf}"; then
    echo "FAIL ${folder}: .github/workflows/${folder}.yml has no 'plugin: ${folder}' input for proxy-image.yml"
    fail=1
    continue
  fi
  if ! grep -Fq "uses: ./.github/workflows/proxy-image.yml" "${wf}"; then
    echo "FAIL ${folder}: .github/workflows/${folder}.yml does not call ./.github/workflows/proxy-image.yml"
    fail=1
    continue
  fi
  # push and pull_request both: the folder's path must appear twice.
  n=$(grep -Fc "      - '${folder}/**'" "${wf}" || true)
  if [ "${n}" -lt 2 ]; then
    echo "FAIL ${folder}: .github/workflows/${folder}.yml must list '${folder}/**' under paths: of both push and pull_request (found ${n} of 2)"
    fail=1
    continue
  fi
  echo "ok   ${folder}"
done

if [ "${seen}" -eq 0 ]; then
  echo "FAIL no plugin folder with a Dockerfile found: run from the repository"
  fail=1
fi

exit "${fail}"
