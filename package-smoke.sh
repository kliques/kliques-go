#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: MIT
#
# package-smoke.sh
# Build and verify reproducible Go SDK release evidence.

set -euo pipefail

readonly -a RELEASE_FILES=(
  "kliques-reference"
  "kliques-mcp"
  "modules.json"
  "sbom.kliques-mcp.cyclonedx.json"
  "sbom.kliques-reference.cyclonedx.json"
)

sha256_manifest() {
  local directory="$1"
  local -a files=()
  local file

  for file in "${RELEASE_FILES[@]}"; do
    files+=("./${file}")
  done

  (
    cd "${directory}"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "${files[@]}"
    else
      shasum -a 256 "${files[@]}"
    fi
  )
}

normalize_modules() {
  local root="$1"
  local module_cache="$2"
  local line

  while IFS= read -r line; do
    line="${line//${module_cache}/<GOMODCACHE>}"
    line="${line//${root}/.}"
    printf '%s\n' "${line}"
  done
}

main() {
  local root
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  cd "${root}"
  test -s LICENSE
  local go="${GO:-}"
  if [[ -z "${go}" ]]; then
    go="$(command -v go || true)"
  fi
  if [[ -z "${go}" && -x "${root}/.tools/go/bin/go" ]]; then
    go="${root}/.tools/go/bin/go"
  fi
  if [[ -z "${go}" ]]; then
    printf 'Go 1.26.12+ is required.\n' >&2
    exit 1
  fi
  go="$(command -v "${go}")"
  if [[ -z "${go}" || ! -x "${go}" ]]; then
    printf 'The configured Go executable is unavailable.\n' >&2
    exit 1
  fi
  if ! command -v cyclonedx-gomod >/dev/null 2>&1; then
    printf 'cyclonedx-gomod is required for SBOM generation.\n' >&2
    exit 1
  fi

  local artifacts="${root}/.build/release"
  local work="${root}/.build/reproducibility"
  local build_output="${work}/build"
  local pass_one="${work}/pass-1"
  local pass_two="${work}/pass-2"
  local home="${work}/home"
  local cache="${work}/go-build-cache"
  local temp="${work}/tmp"
  local gopath module_cache goos goarch cgo_enabled cc cxx ar go_version
  gopath="$("${go}" env GOPATH)"
  module_cache="$("${go}" env GOMODCACHE)"
  goos="$("${go}" env GOOS)"
  goarch="$("${go}" env GOARCH)"
  cgo_enabled="$("${go}" env CGO_ENABLED)"
  cc="$("${go}" env CC)"
  cxx="$("${go}" env CXX)"
  ar="$("${go}" env AR)"
  go_version="$("${go}" version)"

  local -a reproducible_env=(
    "PATH=$(dirname "${go}"):${PATH}"
    "HOME=${home}"
    "XDG_CACHE_HOME=${home}/.cache"
    "TMPDIR=${temp}"
    "LC_ALL=C"
    "LANG=C"
    "TZ=UTC"
    "SOURCE_DATE_EPOCH=0"
    "GOENV=off"
    "GOTELEMETRY=off"
    "GOTOOLCHAIN=local"
    "GOWORK=off"
    "GOFLAGS=-mod=readonly"
    "GOPROXY=off"
    "GOSUMDB=off"
    "GOPATH=${gopath}"
    "GOMODCACHE=${module_cache}"
    "GOCACHE=${cache}"
    "GOOS=${goos}"
    "GOARCH=${goarch}"
    "CGO_ENABLED=${cgo_enabled}"
    "CC=${cc}"
    "CXX=${cxx}"
    "AR=${ar}"
  )

  rm -rf "${artifacts}" "${work}"
  mkdir -p "${home}" "${temp}"

  build_pass() {
    local pass_output="$1"
    rm -rf "${build_output}" "${cache}"
    mkdir -p "${build_output}" "${cache}" "${pass_output}"

    env -i "${reproducible_env[@]}" "${go}" build \
      -trimpath \
      -buildvcs=false \
      -o "${build_output}/kliques-reference" \
      ./cmd/kliques-reference
    env -i "${reproducible_env[@]}" "${go}" build \
      -trimpath \
      -buildvcs=false \
      -o "${build_output}/kliques-mcp" \
      ./cmd/kliques-mcp

    env -i "${reproducible_env[@]}" "${go}" list -m -json all \
      | normalize_modules "${root}" "${module_cache}" \
      > "${build_output}/modules.json"

    env -i "${reproducible_env[@]}" cyclonedx-gomod app \
      -json \
      -output "${build_output}/sbom.kliques-reference.cyclonedx.json" \
      -noserial \
      -notimestamp \
      -main ./cmd/kliques-reference \
      .
    env -i "${reproducible_env[@]}" cyclonedx-gomod app \
      -json \
      -output "${build_output}/sbom.kliques-mcp.cyclonedx.json" \
      -noserial \
      -notimestamp \
      -main ./cmd/kliques-mcp \
      .

    "${build_output}/kliques-reference" --help | grep -q '^Usage:'
    "${build_output}/kliques-mcp" --help | grep -q '^Usage:'
    cp "${build_output}"/* "${pass_output}/"
    sha256_manifest "${pass_output}" > "${pass_output}/SHA256SUMS"
  }

  build_pass "${pass_one}"
  build_pass "${pass_two}"

  local file
  for file in "${RELEASE_FILES[@]}" SHA256SUMS; do
    if ! cmp -s "${pass_one}/${file}" "${pass_two}/${file}"; then
      printf 'Reproducibility check failed for %s.\n' "${file}" >&2
      exit 1
    fi
  done

  mkdir -p "${artifacts}"
  cp "${pass_one}"/* "${artifacts}/"
  cat > "${artifacts}/reproducibility.json" <<EOF
{
  "passes": 2,
  "comparison": "byte-for-byte",
  "goVersion": "${go_version}",
  "target": "${goos}/${goarch}",
  "cgoEnabled": ${cgo_enabled},
  "buildFlags": ["-trimpath", "-buildvcs=false", "-mod=readonly"],
  "environment": {
    "LC_ALL": "C",
    "LANG": "C",
    "TZ": "UTC",
    "SOURCE_DATE_EPOCH": "0",
    "GOENV": "off",
    "GOTOOLCHAIN": "local",
    "GOWORK": "off",
    "GOPROXY": "off",
    "GOSUMDB": "off"
  }
}
EOF
  sha256_manifest "${artifacts}" > "${artifacts}/artifacts.sha256"
  (
    cd "${artifacts}"
    {
      cat artifacts.sha256
      if command -v sha256sum >/dev/null 2>&1; then
        sha256sum ./reproducibility.json
      else
        shasum -a 256 ./reproducibility.json
      fi
    } > SHA256SUMS
  )
  rm "${artifacts}/artifacts.sha256"

  printf 'Go release artifacts are byte-for-byte reproducible.\n'
}

main "$@"
