#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
script="$repo_root/scripts/package-binaries.sh"

tmp_root=$(mktemp -d)
trap 'rm -rf "$tmp_root"' EXIT

pkg_dir="$tmp_root/pkg"
out_dir="$tmp_root/out"

mkdir -p \
  "$pkg_dir/bin" \
  "$pkg_dir/share/bash-completion/completions" \
  "$pkg_dir/share/zsh/site-functions" \
  "$pkg_dir/share/fish/vendor_completions.d"

printf '#!/bin/sh\necho rbw\n' > "$pkg_dir/bin/rbw"
printf '#!/bin/sh\necho rbw-agent\n' > "$pkg_dir/bin/rbw-agent"
chmod 0755 "$pkg_dir/bin/rbw" "$pkg_dir/bin/rbw-agent"

echo "# bash" > "$pkg_dir/share/bash-completion/completions/rbw"
echo "# zsh" > "$pkg_dir/share/zsh/site-functions/_rbw"
echo "# fish" > "$pkg_dir/share/fish/vendor_completions.d/rbw.fish"

archive=$("$script" "$pkg_dir" "v1.2.3-rc.1" "x86_64-unknown-linux-musl" "$out_dir")
expected_archive="$out_dir/rbw-1.2.3-rc.1-x86_64-unknown-linux-musl.tar.gz"

[ "$archive" = "$expected_archive" ] || {
  echo "unexpected archive path: $archive (expected $expected_archive)" >&2
  exit 1
}
[ -s "$archive" ] || {
  echo "archive missing or empty: $archive" >&2
  exit 1
}

contents=$(tar -tzf "$archive")
for expected in \
  "rbw-1.2.3-rc.1-x86_64-unknown-linux-musl/bin/rbw" \
  "rbw-1.2.3-rc.1-x86_64-unknown-linux-musl/bin/rbw-agent" \
  "rbw-1.2.3-rc.1-x86_64-unknown-linux-musl/share/bash-completion/completions/rbw" \
  "rbw-1.2.3-rc.1-x86_64-unknown-linux-musl/share/zsh/site-functions/_rbw" \
  "rbw-1.2.3-rc.1-x86_64-unknown-linux-musl/share/fish/vendor_completions.d/rbw.fish" \
  "rbw-1.2.3-rc.1-x86_64-unknown-linux-musl/LICENSE" \
  "rbw-1.2.3-rc.1-x86_64-unknown-linux-musl/README.md"; do
  grep -Fxq "$expected" <<<"$contents" || {
    echo "missing archive entry: $expected" >&2
    exit 1
  }
done

# Missing binary must fail loudly.
rm "$pkg_dir/bin/rbw-agent"
if "$script" "$pkg_dir" "1.2.3" "x86_64-unknown-linux-musl" "$out_dir" >/dev/null 2>&1; then
  echo "expected failure when rbw-agent is missing" >&2
  exit 1
fi

echo "package-binaries.sh tests passed"
