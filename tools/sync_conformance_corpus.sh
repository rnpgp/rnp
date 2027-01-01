#!/bin/sh
# Copy the versioned conformance corpus into a binding repository.
# Usage: tools/sync_conformance_corpus.sh /path/to/binding-repo
set -eu
if [ "$#" -ne 1 ]; then
  echo "usage: $0 /path/to/binding-repo" >&2
  exit 2
fi
repo=$1
if [ ! -d "$repo" ]; then
  echo "error: $repo is not a directory" >&2
  exit 1
fi
src=$(CDPATH= cd -- "$(dirname -- "$0")/../conformance/v1" && pwd)
dst="$repo/conformance/v1"
mkdir -p "$dst"
# Copy the versioned corpus files; existing files are overwritten in place.
cp -R "$src"/. "$dst"/
echo "synchronized $src -> $dst"
