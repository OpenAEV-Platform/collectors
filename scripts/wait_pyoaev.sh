#!/bin/bash
# On a version tag build, wait until PyPI serves the pyoaev version pinned in
# the pyproject.toml of the current directory, before poetry resolves it.
#
# PyPI is served through a CDN: for a few minutes after pyoaev is uploaded,
# some cache nodes still answer with the previous index, and resolving the
# pinned version there fails with "pyoaev not found". Each miss logs which
# answer lacked the version and the cache headers of that answer.
#
# Usage: scripts/wait_pyoaev.sh [timeout in seconds, default 900]
#
# Does nothing on a branch build, or when the project does not pin an exact
# pyoaev version: only a tag build installs a pyoaev that may be minutes old.

set -euo pipefail

TIMEOUT="${1:-900}"
INTERVAL=30
SIMPLE_INDEX="https://pypi.org/simple/pyoaev/"

if [ -z "${CIRCLE_TAG:-}" ] && [ "${GITHUB_REF_TYPE:-}" != "tag" ]; then
  echo "wait_pyoaev: not a tag build, nothing to wait for"
  exit 0
fi

version="$(sed -nE 's/^[[:space:]]*pyoaev[[:space:]]*=[[:space:]]*"([0-9][0-9A-Za-z.+-]*)".*/\1/p' pyproject.toml 2>/dev/null | head -n 1)"
if [ -z "${version}" ]; then
  echo "wait_pyoaev: no exact pyoaev version pinned in pyproject.toml, nothing to wait for"
  exit 0
fi

headers="$(mktemp)"
body="$(mktemp)"
trap 'rm -f "${headers}" "${body}"' EXIT

cache_info() {
  grep -iE '^(x-served-by|x-cache|age):' "${headers}" | tr -d '\r' | paste -sd ' ' - || true
}

# Prints why the version is not visible yet, or nothing once it is.
missing() {
  local status
  status="$(curl -sS -o "${body}" -D "${headers}" -w '%{http_code}' --max-time 30 \
    "https://pypi.org/pypi/pyoaev/${version}/json" 2>&1)" || {
    echo "release JSON unreachable: ${status}"
    return
  }
  if [ "${status}" != "200" ]; then
    echo "release JSON answered ${status} [$(cache_info)]"
    return
  fi
  status="$(curl -sS -o "${body}" -D "${headers}" -w '%{http_code}' --max-time 30 \
    -H 'Accept: application/vnd.pypi.simple.v1+json' "${SIMPLE_INDEX}" 2>&1)" || {
    echo "simple index unreachable: ${status}"
    return
  }
  if [ "${status}" != "200" ]; then
    echo "simple index answered ${status} [$(cache_info)]"
  elif ! grep -qF "\"${version}\"" "${body}"; then
    echo "simple index does not list the version [$(cache_info)]"
  elif ! grep -qF "pyoaev-${version}-py3-none-any.whl" "${body}"; then
    echo "simple index does not list the wheel [$(cache_info)]"
  fi
}

start="$(date +%s)"
while true; do
  reason="$(missing)"
  if [ -z "${reason}" ]; then
    echo "wait_pyoaev: pyoaev ${version} is on PyPI"
    exit 0
  fi
  elapsed=$(( $(date +%s) - start ))
  if [ "${elapsed}" -ge "${TIMEOUT}" ]; then
    echo "wait_pyoaev: pyoaev ${version} still not visible on PyPI after ${elapsed}s: ${reason}" >&2
    exit 1
  fi
  echo "wait_pyoaev: pyoaev ${version} not visible yet (${reason}), checking again in ${INTERVAL}s"
  sleep "${INTERVAL}"
done
