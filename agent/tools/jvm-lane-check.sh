#!/bin/bash
# The sandbox hides the workstation's Gradle cache and blocks Gradle's daemon.
# Stage locked jars in the directory layout the standalone JVM harness reads.
set -euo pipefail

tools="$(cd "$(dirname "$0")" && pwd)"
cache_home="${GRADLE_USER_HOME:-${XDG_CACHE_HOME:-${TMPDIR:-/tmp}}/muster-jvm-lane}"
cache="$cache_home/caches/modules-2/files-2.1"
central="${MUSTER_MAVEN_REPO_URL:-https://repo.maven.apache.org/maven2}"
central="${central%/}"

run_tmp="$(mktemp -d "${TMPDIR:-/tmp}/muster-jvm-lane-run.XXXXXX")"
tmp_jar=""
cleanup() {
  rm -rf "$run_tmp"
  if [ -n "$tmp_jar" ]; then
    rm -f "$tmp_jar"
  fi
}
trap cleanup EXIT

verify_jar() {
  local expected_digest="$1"
  local jar_path="$2"
  [ -f "$jar_path" ] || return 1
  (
    cd "$(dirname "$jar_path")" &&
      printf '%s  %s\n' "$expected_digest" "$(basename "$jar_path")" | shasum -a 256 -c >/dev/null 2>&1
  )
}

find_verified_jar() {
  local expected_digest="$1"
  local base_dir="$2"
  local jar_name="$3"
  local exact="$base_dir/$expected_digest/$jar_name"
  if [ -e "$exact" ]; then
    verify_jar "$expected_digest" "$exact"
    return $?
  fi
  local candidate
  for candidate in "$base_dir"/*/"$jar_name"; do
    [ -f "$candidate" ] || continue
    if verify_jar "$expected_digest" "$candidate"; then
      return 0
    fi
  done
  return 1
}

while read -r digest coordinate; do
  if ! [[ "$digest" =~ ^[0-9a-f]{64}$ && "$coordinate" =~ ^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*:[A-Za-z0-9_-]+:[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    echo "invalid JVM dependency lock entry" >&2
    exit 1
  fi
  IFS=: read -r group artifact version <<< "$coordinate"
  jar="$artifact-$version.jar"
  artifact_dir="$cache/$group/$artifact/$version"
  if find_verified_jar "$digest" "$artifact_dir" "$jar"; then
    continue
  fi
  destination="$artifact_dir/$digest"
  mkdir -p "$destination"
  tmp_jar="$(mktemp "$destination/.${jar}.tmp.XXXXXX")"
  curl --fail --silent --show-error \
    --retry 5 --retry-connrefused --retry-max-time 180 \
    --connect-timeout 30 --max-time 180 \
    -o "$tmp_jar" "$central/${group//.//}/$artifact/$version/$jar"
  if ! verify_jar "$digest" "$tmp_jar"; then
    rm -f "$tmp_jar"
    tmp_jar=""
    echo "SHA-256 verification failed for $jar" >&2
    exit 1
  fi
  mv -f "$tmp_jar" "$destination/$jar"
  tmp_jar=""
done < "$tools/jvm-dependencies.lock"

cd "$tools/../android/app"
GRADLE_USER_HOME="$cache_home" TMPDIR="$run_tmp" bash "$tools/jvm-tests.sh"
