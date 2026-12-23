#!/bin/sh
# Build an HAProxy release for catalog extraction.
#
#   scripts/build-haproxy.sh <haproxy-repo> <ref> <build-dir> [extra make args]
#
# The release is exported with "git archive" so the repository is not touched.
# Build with every feature that registers sample keywords (OpenSSL, QUIC, ...),
# otherwise the catalog misses them. Lua is not needed: Lua fetches only exist
# once a script registers them.
#
# macOS with Homebrew, for example:
#   scripts/build-haproxy.sh ~/src/haproxy v3.4.0 /tmp/hb TARGET=osx \
#     USE_OPENSSL=1 USE_QUIC=1 \
#     SSL_INC=/opt/homebrew/opt/openssl@3/include SSL_LIB=/opt/homebrew/opt/openssl@3/lib \
#     USE_PCRE2=1 PCRE2_CONFIG=/opt/homebrew/opt/pcre2/bin/pcre2-config
set -eu

[ $# -ge 3 ] || { sed -n '2,15p' "$0"; exit 2; }
repo=$1 ref=$2 dir=$3
shift 3

out="$dir/$ref"
rm -rf "$out"
mkdir -p "$out"
git -C "$repo" archive "$ref" | tar -x -C "$out"
make -C "$out" -j"$(getconf _NPROCESSORS_ONLN)" "$@" >"$out.log" 2>&1 || {
	tail -20 "$out.log"
	exit 1
}
echo "$out/haproxy"
