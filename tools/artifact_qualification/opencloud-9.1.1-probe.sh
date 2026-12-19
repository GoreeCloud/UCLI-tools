#!/usr/bin/env bash
# No production endpoint or credentials accepted. Requires Linux unprivileged user/network namespaces.
set -euo pipefail
[[ ("$#" == 1 || "$#" == 2) && -f "$1" ]] || {
  echo 'usage: bash opencloud-9.1.1-probe.sh <official OpenCloud 9.1.1 Linux/amd64 binary> [guards|exclusive-publisher|roles|native-roles]' >&2
  exit 2
}
case "${2:-guards}" in
  guards) testcase=opencloud_probe.py ;;
  exclusive-publisher) testcase=opencloud_publisher_probe.py ;;
  roles|native-roles) testcase=opencloud_roles_probe.py ;;
  *) echo 'unknown synthetic fixture mode' >&2; exit 2 ;;
esac
probe="$(cd "$(dirname "$0")" && pwd)/$testcase"
src="$(realpath "$1")"
parent_netns="$(readlink /proc/self/ns/net)"
exec env -i PATH=/usr/bin:/bin LC_ALL=C PARENT_NETNS="$parent_netns" unshare -Urn bash -s -- "$src" "$probe" "${2:-guards}" <<'NAMESPACE'
set -euo pipefail
[[ "$(readlink /proc/self/ns/net)" != "$PARENT_NETNS" ]]
umask 077
root="$(mktemp -d)"
server=
cleanup() {
  if [[ -n "$server" ]]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  rm -rf -- "$root"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
python3 - <<'PY_LOOPBACK'
import fcntl, socket, struct
with open("/proc/net/dev", encoding="ascii") as interfaces:
    assert [line.split(":", 1)[0].strip() for line in list(interfaces)[2:]] == ["lo"]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    flags = struct.unpack("16sH14x", fcntl.ioctl(s.fileno(), 0x8913, struct.pack("16sH14x", b"lo", 0)))[1]
    fcntl.ioctl(s.fileno(), 0x8914, struct.pack("16sH14x", b"lo", flags | 1))
PY_LOOPBACK
cp -- "$1" "$root/opencloud"
test "$(wc -c <"$root/opencloud")" = 141574520
printf '%s  %s\n' 13af2fdcb5639d7713ebbaf42250530808e6dff3fcc5d4db7923b9b2449d189c "$root/opencloud" | sha256sum -c
chmod 700 "$root/opencloud"
export HOME="$root" OC_BASE_DATA_PATH="$root/data" OC_CONFIG_DIR="$root/config"
export OC_URL="https://localhost:19200" PROXY_HTTP_ADDR="127.0.0.1:19200"
export OC_INSECURE=true PROXY_TLS=true PROXY_ENABLE_BASIC_AUTH=true GOMEMLIMIT=512MiB
export LAB_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
mkdir "$OC_CONFIG_DIR" "$OC_BASE_DATA_PATH"
"$root/opencloud" init --config-path "$OC_CONFIG_DIR" --admin-password "$LAB_PASSWORD" --insecure yes >"$root/init.log" 2>&1
"$root/opencloud" server >"$root/server.log" 2>&1 &
server=$!
export LAB_SERVER_PID="$server"
python3 -I "$2" "$3"
NAMESPACE
