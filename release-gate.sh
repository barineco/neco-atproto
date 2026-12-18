#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
car_fixture="${root}/codegen/inputs/protocol/sources/ipld/specs/transport/car/fixture/carv1-basic/carv1-basic.car"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

select_python() {
  for candidate in python3.12 python3.14 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.14 python3; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      if "${candidate}" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
        command -v "${candidate}"
        return 0
      fi
    fi
  done
  echo "Python >= 3.12 is required to test packages/python" >&2
  return 1
}

select_gleam() {
  for candidate in gleam "${HOME}/.local/bin/gleam"; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      command -v "${candidate}"
      return 0
    fi
  done
  echo "gleam executable not found" >&2
  return 1
}

configure_java() {
  if [ -n "${JAVA_HOME:-}" ] && "${JAVA_HOME}/bin/java" -version 2>&1 | grep -q '"21\.'; then
    return 0
  fi
  for candidate in \
    "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home" \
    "/usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home"; do
    if [ -x "${candidate}/bin/java" ]; then
      export JAVA_HOME="${candidate}"
      return 0
    fi
  done
  if [ -x /usr/libexec/java_home ]; then
    detected="$(/usr/libexec/java_home -v 21 2>/dev/null || true)"
    if [ -n "${detected}" ]; then
      export JAVA_HOME="${detected}"
      return 0
    fi
  fi
}

python_bin="$(select_python)"
gleam_bin="$(select_gleam)"
configure_java
java_bin="${JAVA_HOME:+${JAVA_HOME}/bin/}java"

cd "${root}"
"${python_bin}" "${root}/codegen/scripts/fetch-sources.py" --group car-fixture
cargo fmt --all --check
python3 -I verification/clippy_gate.py
cargo test --workspace
"${python_bin}" packages/rust/tests/verify_sdk_library_only.py

"${python_bin}" -m venv "${work}/venv"
"${work}/venv/bin/python" -m pip install -q "${root}/packages/python[dev]"
(cd packages/python && "${work}/venv/bin/python" -m pytest tests)

(cd packages/typescript && npm install --no-save --package-lock=false)
(cd packages/typescript && npm run -s build && npx --no-install vitest run)

(cd packages/gleam && "${gleam_bin}" test)

(cd packages/java && ./gradlew build)
java_classpath="$(cd packages/java && ./gradlew -q printSmokeClasspath)"
for smoke in \
  neco.atproto.wire.WireSmoke \
  neco.atproto.wire.ValuePathSmoke \
  neco.atproto.permission.PermissionSmoke \
  neco.atproto.network.RetryRuleSetSmoke \
  neco.atproto.goals.GoalsSmoke \
  neco.atproto.client.ClientSmoke \
  neco.atproto.stream.CodecSmoke \
  neco.atproto.stream.BytesEntriesTest; do
  "${java_bin}" -cp "${java_classpath}" "${smoke}"
done
"${java_bin}" -cp "${java_classpath}" neco.atproto.stream.CodecCarVectorSmoke "${car_fixture}"
