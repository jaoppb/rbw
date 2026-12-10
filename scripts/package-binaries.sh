#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <package-dir> <version> <target> <output-dir>" >&2
  exit 2
}

[ "$#" -eq 4 ] || usage

pkg_dir=$1
version=${2#v}
target=$3
out_dir=$4

[ -d "$pkg_dir" ] || {
  echo "package directory not found: $pkg_dir" >&2
  exit 1
}

[ -n "$version" ] || {
  echo "version must not be empty" >&2
  exit 1
}

[ -n "$target" ] || {
  echo "target must not be empty" >&2
  exit 1
}

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

for bin in rbw rbw-agent; do
  [ -x "$pkg_dir/bin/$bin" ] || {
    echo "missing executable $pkg_dir/bin/$bin" >&2
    exit 1
  }
done

for comp in \
  share/bash-completion/completions/rbw \
  share/zsh/site-functions/_rbw \
  share/fish/vendor_completions.d/rbw.fish; do
  [ -s "$pkg_dir/$comp" ] || {
    echo "missing completion $pkg_dir/$comp" >&2
    exit 1
  }
done

for doc in LICENSE README.md; do
  [ -f "$repo_root/$doc" ] || {
    echo "missing $repo_root/$doc" >&2
    exit 1
  }
done

mkdir -p "$out_dir"
out_dir_abs=$(cd "$out_dir" && pwd)

stage_root=$(mktemp -d)
trap 'rm -rf "$stage_root"' EXIT

archive_name="rbw-${version}-${target}"
stage_dir="$stage_root/$archive_name"

mkdir -p \
  "$stage_dir/bin" \
  "$stage_dir/share/bash-completion/completions" \
  "$stage_dir/share/zsh/site-functions" \
  "$stage_dir/share/fish/vendor_completions.d"

cp -L "$pkg_dir/bin/rbw" "$stage_dir/bin/rbw"
cp -L "$pkg_dir/bin/rbw-agent" "$stage_dir/bin/rbw-agent"
chmod 0755 "$stage_dir/bin/rbw" "$stage_dir/bin/rbw-agent"

cp -L "$pkg_dir/share/bash-completion/completions/rbw" "$stage_dir/share/bash-completion/completions/rbw"
cp -L "$pkg_dir/share/zsh/site-functions/_rbw" "$stage_dir/share/zsh/site-functions/_rbw"
cp -L "$pkg_dir/share/fish/vendor_completions.d/rbw.fish" "$stage_dir/share/fish/vendor_completions.d/rbw.fish"

cp "$repo_root/LICENSE" "$stage_dir/LICENSE"
cp "$repo_root/README.md" "$stage_dir/README.md"

archive_path="$out_dir_abs/${archive_name}.tar.gz"
tar -C "$stage_root" -czf "$archive_path" "$archive_name"
echo "$archive_path"
