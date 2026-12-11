#!/usr/bin/env bash
# ww-install.sh - WaterWall tunnel installer. One file, many independent tunnels.
#
#   entry = listens. Users connect here.
#   exit  = dials in. Traffic exits to a local service.
#
# Usage
#   No arguments -> menu, then prompts.
#   Every prompted value has a flag; a flag skips its prompt, and the
#   paste-ready command printed at the end carries them to the other box.
#
#   ./ww-install.sh entry --name en1 --peer <EXIT_IP> --port 2053
#   ./ww-install.sh exit  --name ex1 --peer <ENTRY_IP> --port 2053 --pass <SECRET>
#
# Flags
#   --name SLUG       tunnel name: a-z 0-9 '-', 1..15 chars, must be unique
#   --peer IP         the other box's public IP (IPv4, or IPv6 on L4 carriers) (required)
#   --port N          carrier port, the same on both ends   (default: a random free port)
#   --carrier C       tcp | udp | enet | gns | rtmp | ping | ping6 | ping6-6in4 |
#                     a raw protocol: esp gre icmp ah sctp l2tp ipip, or any
#                     number 0-255 except 6 and 17
#                     ping/ping6/ping6-6in4 = ICMP echo (proto 1) / ICMPv6-in-IPv4
#                     (proto 58) / IPv6-in-IPv4 (proto 41)               (default tcp)
#   --net SUBNET      raw/ping TUN /24 subnet, e.g. 10.10.20 or 10.10.20.0/24
#                     (default: auto-picked free 10.10.X for raw, hash-derived for ping)
#   --spoof-src IP    the source THIS box forges on its carrier packets
#   --spoof-dst IP    the source the OTHER box forges when sending here
#   --reality on|off  TLS-mimicking handshake on the carrier         (default on)
#   --encrypt on|off  AEAD encryption layer instead of / as well as Reality
#   --pkt-encrypt on|off  raw and ping carriers, 1.5.3+: encrypt each carried packet (packet-mode
#                     XChaCha20-Poly1305, +40 bytes per packet, tun MTU defaults to 1340)
#   --pass SECRET     shared secret, letters and digits, <=32 chars
#   --local-ip IP     this box's public IP, overriding detection (matches --peer family)
#   --users-port N    entry: user entry port                (default 21112; kept on re-runs)
#   --users-addr IP   entry: address the user entry port listens on (default 127.0.0.1;
#                     0.0.0.0 lets clients connect to this box directly). Kept on re-runs
#   --workers N       event workers, 0 = one per core      (default 0)
#   --opaque MODE     ping/ping6 carriers, 1.5.3+: RawSocket opaque-flow-mode
#                     (prefix|peer|spread|auto); v1.6+ defaults to peer beside IpOverrider
#   --mtu N           packet size budget, 576..1500 (default 1380, ping6-6in4 1340):
#                     tun device-mtu of raw/ping carriers, datagram size of udp/enet/gns.
#                     Lower it only if --probe-mtu says the path needs it
#   --probe-mtu       with --peer: find the largest packet that crosses the path to that
#                     host unfragmented (DF pings) and say what --mtu would fit; --bench
#                     does the same before it pushes
#   --set-mtu N       with --name: put that MTU on an existing raw, ping, udp, enet or gns tunnel
#                     (backup, restart, automatic revert); run it on both ends
#   --set-ip          with --name: update peer/local IP in place (--peer IP, --local-ip IP,
#                     and for raw tunnels --spoof-src/--spoof-dst); preserves ports and layers
#   --exit HOST:PORT  exit: where traffic exits      (default 127.0.0.1:21112)
#   --cover HOST:PORT entry: Reality fallback site (default: the SNI's address, port 443); checked from
#                     the entry box before installing (a cover that is down, expired or not
#                     valid for the SNI stops the Reality handshake)
#   --check-cover     test a Reality cover without installing: --cover HOST:PORT --sni NAME,
#                     or --name TUNNEL, or nothing for every Reality tunnel on this box
#   --sni NAME        Reality cover website name, required with Reality (or set WW_SNI)
#   --bin PATH        use a local Waterwall binary, skip the GitHub download
#   --sha256 HEX      expect this SHA-256 for the downloaded release zip instead of the
#                     pinned one (or set WW_SHA256); a mismatch installs nothing
#   --bench-mb N      --bench only: megabytes to push             (default 20)
#   --bench           measure this carrier instead of serving: throwaway tunnel,
#                     free ports, built-in sink at the exit, default 20 MB push, MB/s.
#                     Run it on the exit box first; it prints the entry command.
#   --upgrade         bring every tunnel on this box to the current settings
#                     (workers, BBR, multi-queue, Waterwall binary) in place
#                     with --dry-run: print what would change per tunnel, touch nothing
#   --only NAME[,NAME] --upgrade only: leave every other tunnel alone; the shared
#                     binary is then not swapped unless --swap-binary is also given
#   --swap-binary     --upgrade --only: swap the shared binary anyway
#   --no-bbr-persist  do not write the boot-time BBR files (see persist_bbr)
#   --prune-logs      show where the log space went and delete what this
#                     installer no longer writes (asks before each step)
#   --status          print every tunnel on this box once and exit
#   --dry-run         print core.json, nodes.json and the unit; install nothing
#   --min-rev N       abort if this script is older than revision N (used by peer commands)
#   -h | --help       this text
#
# Layout, one directory per tunnel, one shared binary:
#   /usr/local/bin/Waterwall
#   /etc/waterwall/<name>/{core.json,nodes.json,install.conf}
#   /etc/systemd/system/waterwall@.service          template
#   /etc/systemd/system/waterwall@<name>.service.d/tun.conf
# =============================================================================

# menu actions run in a subshell on purpose: a die inside one flow must not
# end the session, and per-flow state must not leak into the next one
# shellcheck disable=SC2030,SC2031
set -euo pipefail
shopt -s inherit_errexit      # a die inside $( ) must stop the script, not resume with ""
umask 077                     # configs, backups and install.conf hold the shared secret: root only

INSTALLER_VERSION=v2.0.0
SCRIPT_REV=5                  # monotonic CLI/behavior revision; bumped when peer commands require a fix
WW_VERSION=v1.6.3             # pinned release tag; both ends must match
# SHA-256 of $WW_VERSION release zips; every download is checked against these.
WW_SHA_X64=013e27df71452d04180bb6e209a63dba43cc4a9f214abea1c5baf32b1e02ff9d
WW_SHA_X64_OLD=62d6252a255f4431dc3dd43baa3a6b80559db44eadac94d3ad9028293933372d
WW_SHA_ARM64=d8cea094b2ddf9dd1789cd2ac60fbd7b6e7033260b296f5531297fe6711894d1
BASE=${WW_BASE:-/etc/waterwall}       # overridable for the selftest
BIN=${WW_BIN:-/usr/local/bin/Waterwall}
UNITDIR=${WW_UNITDIR:-/etc/systemd/system}   # overridable for the selftest
TEMPLATE=$UNITDIR/waterwall@.service
# Fresh timestamp per call so repeated edits in one menu session do not overwrite backups.
stamp() { date -u +%Y%m%dT%H%M%SZ; }
SCRIPT_SHA=$(sha256sum "$0" 2>/dev/null | cut -d' ' -f1) || SCRIPT_SHA=""
case "$SCRIPT_SHA" in ''|*[!0-9a-f]*) SCRIPT_SHA="" ;; esac
[ "${#SCRIPT_SHA}" = 64 ] || SCRIPT_SHA=""
SCRIPT_ID=${SCRIPT_SHA:0:8}
[ -n "$SCRIPT_ID" ] || SCRIPT_ID=unknown
WW_MIRROR=${WW_MIRROR:-}
# Optional mirror, tried once if GitHub is unreachable and WW_MIRROR is unset. It must
# hold the release zips named <asset>-<version>.zip; downloads are hash-checked.
WW_MIRROR_BASE=${WW_MIRROR_BASE:-}
WW_SNI=${WW_SNI:-}            # default cover website name; none is built in
WW_COVER=${WW_COVER:-}        # default cover HOST:PORT

# Minimal colour for prompts, success, warning and error; off when piped.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_CY=$'\033[36m'; C_GR=$'\033[32m'; C_YE=$'\033[33m'; C_RE=$'\033[31m'; C_RST=$'\033[0m'
else
  C_CY=""; C_GR=""; C_YE=""; C_RE=""; C_RST=""
fi

# Per-run state
role="" slug="" peer="" port="" kind="" proto="" ssrc="" sdst="" pass="" bin="" net=""
local_ip="" reality="" encrypt="" pkt_encrypt="" dry=0 bin_sha="" installed_ww_version=""
users_port="" users_addr="" exit_target="" cover="" sni=""
cli_set_users_port=0 cli_set_users_addr=0 cli_set_exit=0 updating_existing=0
NP_PORT="" NP_USERS_PORT="" NP_USERS_ADDR="" NP_EXIT=""
NI_PEER="" NI_LOCAL_IP=""
bench=0 BENCH_MB=20            # --bench: throwaway tunnel + one 20 MB push
do_upgrade=0                   # --upgrade: patch existing configs in place
only=""                      # --only: comma list of tunnels --upgrade may touch
swap_binary=0                  # --swap-binary: swap the shared binary even with --only
no_bbr_persist=0               # --no-bbr-persist: leave /etc/sysctl.d alone
do_prune=0                     # --prune-logs: delete WaterWall's log files
do_status=0
workers=""                     # event workers; empty = one per core
opaque=""                      # --opaque: RawSocket opaque-flow-mode for the ping carrier; empty = omit
mtu=""                         # --mtu: tun device-mtu; empty = 1380
mtu_probed=0                   # 1 when mtu came from ask_mtu_check
set_mtu=""                     # --set-mtu: put this device-mtu on the tunnel named by --name
do_set_ip=0                    # --set-ip: update peer/local IP in place on the tunnel named by --name
do_probe=0                     # --probe-mtu: measure the path MTU to --peer and exit
do_cover=0                     # --check-cover: test the Reality cover and exit
want_sha=${WW_SHA256:-}        # --sha256: expected SHA-256 of the release zip
WW_WORKERS="" MIN_UNUSED=""     # resolved from workers
resolved_bin=""
_UPG_TDIR=""                   # dry-run scratch dir for upgrade_configs trap

# resolved per tunnel
SLUG="" INDEX="" TUN="" NET="" DIR="" UNIT=""

die() { printf '%sww-install: %s%s\n' "$C_RE" "$*" "$C_RST" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

usage() { sed -n '/^# ww-install.sh/,/^# =\+$/p' "$0" | sed 's/^# \{0,1\}//' | sed '$d'; }

# Helpers

is_ipv4() {
  local IFS=. a b c d p
  case "${1:-}" in ''|*[!0-9.]*|.*|*.) return 1 ;; esac
  read -r a b c d <<< "${1:-}" || return 1
  for p in "$a" "$b" "$c" "$d"; do
    case "$p" in ''|0?*|*[!0-9]*) return 1 ;; esac
    [ "${#p}" -le 3 ] && [ "$p" -le 255 ] || return 1
  done
}

is_ipv6() {
  local ip=${1:-} left="" right="" g=""
  local -a parts=() lp=() rp=()
  case "$ip" in ''|*[!0-9A-Fa-f:]*|*:::*) return 1 ;; *:*:*) ;; *) return 1 ;; esac
  case "$ip" in :|:[!:]*|*[!:]:) return 1 ;; esac
  if [[ "$ip" == *::* ]]; then
    left=${ip%%::*}
    right=${ip#*::}
    case "$right" in *::*) return 1 ;; esac
    if [ -n "$left" ]; then IFS=: read -ra lp <<< "$left"; fi
    if [ -n "$right" ]; then IFS=: read -ra rp <<< "$right"; fi
    [ $(( ${#lp[@]} + ${#rp[@]} )) -le 7 ] || return 1
    for g in ${lp[@]+"${lp[@]}"} ${rp[@]+"${rp[@]}"}; do
      case "$g" in ''|*[!0-9A-Fa-f]*) return 1 ;; esac
      [ "${#g}" -le 4 ] || return 1
    done
  else
    IFS=: read -ra parts <<< "$ip"
    [ "${#parts[@]}" -eq 8 ] || return 1
    for g in "${parts[@]}"; do
      case "$g" in ''|*[!0-9A-Fa-f]*) return 1 ;; esac
      [ "${#g}" -le 4 ] || return 1
    done
  fi
  return 0
}

is_ip() { is_ipv4 "${1:-}" || is_ipv6 "${1:-}"; }
strip_ip_brackets() { local v=${1:-}; case "$v" in \[*\]) v=${v#\[}; v=${v%\]} ;; esac; printf '%s' "$v"; }
ip_cidr() { if is_ipv6 "${1:-}"; then printf '%s/128' "$1"; else printf '%s/32' "$1"; fi; }
listen_bind() { if is_ipv6 "${1:-}"; then printf '::'; else printf '0.0.0.0'; fi; }
url_host() { if is_ipv6 "${1:-}"; then printf '[%s]' "$1"; else printf '%s' "$1"; fi; }

peer_slug_suffix() {
  local ip=${1:-} sfx="" part
  local -a parts=()
  if is_ipv6 "$ip"; then
    ip=${ip,,}
    IFS=: read -ra parts <<< "$ip"
    for part in ${parts[@]+"${parts[@]}"}; do
      [ -n "$part" ] && sfx=$part
    done
    printf '%s' "${sfx:-v6}"
  else
    printf '%s' "${ip##*.}"
  fi
}

expand_ipv6() {
  local ip=${1:-} left="" right="" g="" out=""
  local -a lp=() rp=() all=()
  ip=${ip,,}
  if [[ "$ip" == *::* ]]; then
    left=${ip%%::*}
    right=${ip#*::}
    [ -z "$left" ] || IFS=: read -ra lp <<< "$left"
    [ -z "$right" ] || IFS=: read -ra rp <<< "$right"
    local z=$(( 8 - ${#lp[@]} - ${#rp[@]} ))
    all=( ${lp[@]+"${lp[@]}"} )
    while [ "$z" -gt 0 ]; do all+=("0"); z=$((z - 1)); done
    all+=( ${rp[@]+"${rp[@]}"} )
  else
    IFS=: read -ra all <<< "$ip"
  fi
  for g in "${all[@]}"; do
    printf -v g '%04x' "0x${g:-0}"
    out="${out:+$out:}$g"
  done
  printf '%s' "$out"
}

is_private6() {
  local ip=${1:-} exp=""
  is_ipv6 "$ip" || return 0
  exp=$(expand_ipv6 "$ip")
  case "$exp" in
    0000:0000:0000:0000:0000:0000:0000:000[01]|fe[89ab]*|f[cd]*) return 0 ;;
  esac
  return 1
}

is_port() { case "${1:-}" in ''|0*|*[!0-9]*) return 1;; esac; [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

is_private() {
  case "${1:-}" in
    ""|10.*|127.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;   # CGNAT 100.64/10
  esac
  return 1
}

# raw carrier: any protocol number the binary accepts (not 6, not 17)
is_raw() { [ "$kind" = raw ]; }
is_ping_kind() { case "${1:-$kind}" in ping|ping6|ping6-6in4) return 0 ;; *) return 1 ;; esac; }
is_tun_kind() { case "${1:-$kind}" in raw|ping|ping6|ping6-6in4) return 0 ;; *) return 1 ;; esac; }
is_udp_kind() { case "${1:-$kind}" in udp|enet|gns) return 0 ;; *) return 1 ;; esac; }
default_mtu() {
  if [ "${kind:-}" = ping6-6in4 ] && [ "${pkt_encrypt:-off}" = on ]; then printf '1300'
  elif [ "${kind:-}" = ping6-6in4 ] || [ "${pkt_encrypt:-off}" = on ]; then printf '1340'
  else printf '1380'; fi
}
valid_proto() {
  local n=$1
  case "$n" in ''|0?*|*[!0-9]*) return 1;; esac
  [ "$n" -ge 0 ] && [ "$n" -le 255 ] || return 1
  case "$n" in 6|17) return 1 ;; esac
}

# One prompt, one answer. Empty answer or EOF takes the default.
ask() {
  printf '%s[-]%s %s [%s]: ' "$C_CY" "$C_RST" "$1" "$2" >&2
  local v=""
  read -r v || v=""
  printf '%s' "${v:-$2}"
}

gen_secret() { od -An -tx1 -N12 /dev/urandom | tr -d ' \n'; }

# Local only: with no outside access there is no external service to ask.
detect_local_ip() {
  local ip iface cand
  ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}') || ip=""
  if is_private "$ip"; then ip=""; fi
  if [ -z "$ip" ]; then
    iface=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}') || iface=""
    if [ -n "$iface" ]; then
      while IFS= read -r cand; do
        cand=${cand%%/*}
        if is_ipv4 "$cand" && ! is_private "$cand"; then ip=$cand; break; fi
      done < <(ip -4 -o addr show scope global dev "$iface" 2>/dev/null | awk '{print $4}')
    fi
  fi
  printf '%s' "$ip"
}

detect_local_ip6() {
  local ip="" iface="" cand=""
  ip=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}') || ip=""
  if ! is_ipv6 "$ip" || is_private6 "$ip"; then ip=""; fi
  if [ -z "$ip" ]; then
    iface=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}') || iface=""
    if [ -n "$iface" ]; then
      while IFS= read -r cand; do
        cand=${cand%%/*}
        if is_ipv6 "$cand" && ! is_private6 "$cand"; then ip=$cand; break; fi
      done < <(ip -6 -o addr show scope global dev "$iface" 2>/dev/null | awk '{print $4}')
    fi
  fi
  printf '%s' "$ip"
}

detect_peer_local_ip() {
  if is_ipv6 "${peer:-}"; then detect_local_ip6; else detect_local_ip; fi
}

# Tunnel registry

tunnels_list() {
  local d
  for d in "$BASE"/*/; do
    [ -f "$d/install.conf" ] || continue
    basename "$d"
  done
}

valid_slug() {
  case "${1:-}" in ''|*[!a-z0-9-]*) return 1 ;; esac
  case "$1" in [a-z0-9]*) ;; *) return 1 ;; esac
  [ "${#1}" -le 15 ]
}

slug_taken() { [ -e "$BASE/$1" ] || [ -e "$UNITDIR/waterwall@$1.service.d" ]; }

conf_get() { sed -n "s/^$2=//p;T;q" "$1" 2>/dev/null || true; }
conf_set() { if grep -q "^$2=" "$1" 2>/dev/null; then sed -i "s|^$2=.*|$2=$3|" "$1"; else printf '%s=%s\n' "$2" "$3" >> "$1"; fi; }

next_index() {
  local used="" d i
  for d in "$BASE"/*/; do
    [ -f "$d/install.conf" ] || continue
    case "$(conf_get "$d/install.conf" carrier)" in raw|ping|ping6|ping6-6in4) ;; *) continue ;; esac
    i=$(conf_get "$d/install.conf" index)
    [ -n "$i" ] && used="$used $i"
  done
  for i in 0 1 2 3 4 5 6 7 8 9; do
    case " $used " in *" $i "*) ;; *) say "$i"; return 0 ;; esac
  done
  die "no free tunnel index (0-9) on this box"
}

read_conf() {
  local k v
  [ -f "$1" ] || return 0
  while IFS='=' read -r k v; do
    case "$k" in
      slug|index|tun|net|role|peer|port|carrier|proto|ssrc|sdst|pass|local_ip|users_port|users_addr|exit_target|cover|sni|reality|encrypt|pkt_encrypt|workers|opaque|mtu|ww_version|bin_sha)
        printf -v "$k" '%s' "$v" ;;
    esac
  done < "$1"
}

load_tunnel() {
  reset_state
  SLUG=$1
  DIR=$BASE/$SLUG
  UNIT="waterwall@$SLUG.service"
  read_conf "$DIR/install.conf"
  kind=${carrier:-"$kind"}
  if [ -n "$mtu" ]; then MTU=$mtu
  else MTU=$(default_mtu); fi
  if is_tun_kind; then
    INDEX=${index:-${INDEX:-0}}
    case "$INDEX" in ''|0?*|*[!0-9]*) INDEX=0 ;; esac
    TUN=${tun:-${TUN:-wwesp$INDEX}}
    if is_ping_kind; then
      NET=${net:-${NET:-$(ping_net)}}
    else
      NET=${net:-${NET:-172.31.$((90 + INDEX))}}
    fi
  else
    INDEX=${index:-""}
    TUN=${tun:-""}
    NET=${net:-""}
  fi
}

pick_tunnel() {
  local list=() s i=1 n pick
  while IFS= read -r s; do list+=("$s"); done < <(tunnels_list)
  n=${#list[@]}
  if [ "$n" -eq 0 ]; then
    say "no managed tunnels here ($BASE)"
    local u wd
    u=$(foreign_units 2>/dev/null | head -1) || u=""
    if [ -n "$u" ]; then
      wd=$(systemctl show -p WorkingDirectory --value "$u" 2>/dev/null) || wd=""
      say "unmanaged: $u${wd:+ in $wd}"
      say "re-add it with this installer using the same peer, port and secret;"
      say "it then becomes managed, and the old unit can be removed from this menu."
    fi
    return 1
  fi
  if [ "$n" -eq 1 ]; then load_tunnel "${list[0]}"; return 0; fi

  say ""
  say "tunnels on this box:"
  for s in "${list[@]}"; do
    ( read_conf "$BASE/$s/install.conf"
      if systemctl is-active --quiet "waterwall@$s.service" 2>/dev/null; then
        printf '  %s) %-14s %-7s %-10s port %-5s %s\n' "$i" "$s" "${role:-?}" \
          "${carrier:-?}${proto:+ proto-$proto}" "${port:-?}" "${C_GR}active${C_RST}"
      else
        printf '  %s) %-14s %-7s %-10s port %-5s %s\n' "$i" "$s" "${role:-?}" \
          "${carrier:-?}${proto:+ proto-$proto}" "${port:-?}" "inactive"
      fi )
    i=$((i + 1))
  done
  pick=$(ask "Which tunnel? (number)" "1")
  case "$pick" in ''|0*|*[!0-9]*) die "not a number: $pick" ;; esac
  if [ "$pick" -lt 1 ] || [ "$pick" -gt "$n" ]; then die "no tunnel $pick"; fi
  load_tunnel "${list[$((pick - 1))]}"
}

tunnel_uses_port() {   # port, except-slug
  local d name p up cr
  for d in "$BASE"/*/; do
    [ -f "$d/install.conf" ] || continue
    name=$(basename "$d")
    [ "$name" = "$2" ] && continue
    p=$(conf_get "$d/install.conf" port)
    up=$(conf_get "$d/install.conf" users_port)
    # a raw or ping tunnel's carrier port lives on its own tun subnet, not on a public socket
    cr=$(conf_get "$d/install.conf" carrier)
    if is_tun_kind "$cr"; then p=""; fi
    if [ "$p" = "$1" ] || [ "$up" = "$1" ]; then return 0; fi
  done
  return 1
}

tunnel_uses_net() {   # net, except-slug
  local d name n
  for d in "$BASE"/*/; do
    [ -f "$d/install.conf" ] || continue
    name=$(basename "$d")
    [ "$name" = "$2" ] && continue
    n=$(conf_get "$d/install.conf" net)
    if [ "$n" = "$1" ]; then return 0; fi
  done
  return 1
}

port_busy() { { ss -lnt 2>/dev/null; ss -lnu 2>/dev/null; } | awk -v p=":$1" '$4 ~ p"$" {f=1} END{exit !f}'; }

free_port() {   # base: first port at or above it that is neither listening nor owned by a tunnel
  local p=$1
  while [ "$p" -lt "$(($1 + 200))" ]; do
    if ! port_busy "$p" && ! tunnel_uses_port "$p" ""; then printf '%s' "$p"; return 0; fi
    p=$((p + 1))
  done
  die "no free port in $1..$(($1 + 199))"
}

random_port() {   # a free port in 20000-31999, below the ephemeral range
  local p i
  for i in $(seq 1 50); do
    p=$((20000 + (RANDOM * 32768 + RANDOM) % 12000))
    if ! port_busy "$p" && ! tunnel_uses_port "$p" ""; then printf '%s' "$p"; return 0; fi
  done
  free_port 20000
}

find_free_tun_subnet() {   # finds first 10.10.X subnet not taken by a tunnel or kernel route
  local i sub netinfo
  netinfo=$( { ip route 2>/dev/null; ip addr 2>/dev/null; } || true )
  for i in $(seq 10 99); do
    sub="10.10.$i"
    if tunnel_uses_net "$sub" "${slug:-}" 2>/dev/null; then continue; fi
    if grep -Eq "(^|[^0-9])${sub//./\\.}\." <<<"$netinfo"; then continue; fi
    printf '%s' "$sub"
    return 0
  done
  printf '10.10.10'
}

lookup_ipv4() {   # resolves hostname to IPv4; returns 1 when it cannot
  local domain=$1 ip=""
  if is_ipv4 "$domain"; then printf '%s' "$domain"; return 0; fi
  if command -v getent >/dev/null 2>&1; then
    ip=$(getent ahostsv4 "$domain" 2>/dev/null | awk '{print $1; exit}') || ip=""
  fi
  if [ -n "$ip" ] && is_ipv4 "$ip"; then
    printf '%s' "$ip"
    return 0
  fi
  return 1
}

resolve_domain_ip() {   # resolves hostname to IPv4, or dies
  if lookup_ipv4 "$1"; then return 0; fi
  die "could not resolve $1 to an IPv4 address; pass --cover HOST:PORT"
}

# Arguments

carrier_spec=""
parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      entry|exit) role=$1; shift ;;
      --name)       [ $# -ge 2 ] || die "--name needs a value"; slug=$2; shift 2 ;;
      --peer)       [ $# -ge 2 ] || die "--peer needs a value"; peer=$(strip_ip_brackets "$2"); shift 2 ;;
      --port)       [ $# -ge 2 ] || die "--port needs a value"; port=$2; shift 2 ;;
      --carrier)    [ $# -ge 2 ] || die "--carrier needs a value"; carrier_spec=$2; shift 2 ;;
      --spoof-src)  [ $# -ge 2 ] || die "--spoof-src needs a value"; ssrc=$2; shift 2 ;;
      --spoof-dst)  [ $# -ge 2 ] || die "--spoof-dst needs a value"; sdst=$2; shift 2 ;;
      --reality)    [ $# -ge 2 ] || die "--reality needs on or off"; reality=$2; shift 2 ;;
      --encrypt)    [ $# -ge 2 ] || die "--encrypt needs on or off"; encrypt=$2; shift 2 ;;
      --pkt-encrypt) [ $# -ge 2 ] || die "--pkt-encrypt needs on or off"; pkt_encrypt=$2; shift 2 ;;
      --pass)       [ $# -ge 2 ] || die "--pass needs a value"; pass=$2; shift 2 ;;
      --local-ip)   [ $# -ge 2 ] || die "--local-ip needs a value"; local_ip=$(strip_ip_brackets "$2"); shift 2 ;;
      --net)        [ $# -ge 2 ] || die "--net needs a value"; net=$2; shift 2 ;;
      --users-port) [ $# -ge 2 ] || die "--users-port needs a value"; users_port=$2; cli_set_users_port=1; shift 2 ;;
      --users-addr) [ $# -ge 2 ] || die "--users-addr needs a value"; users_addr=$2; cli_set_users_addr=1; shift 2 ;;
      --exit)       [ $# -ge 2 ] || die "--exit needs a value"; exit_target=$2; cli_set_exit=1; shift 2 ;;
      --cover)      [ $# -ge 2 ] || die "--cover needs a value"; cover=$2; shift 2 ;;
      --sni)        [ $# -ge 2 ] || die "--sni needs a value"; sni=$2; shift 2 ;;
      --bin)        [ $# -ge 2 ] || die "--bin needs a value"; bin=$2; shift 2 ;;
      --sha256)     [ $# -ge 2 ] || die "--sha256 needs a value"; want_sha=$2; shift 2 ;;
      --workers)    [ $# -ge 2 ] || die "--workers needs a value"; workers=$2; shift 2 ;;
      --opaque)     [ $# -ge 2 ] || die "--opaque needs a value"; opaque=$2; shift 2 ;;
      --mtu)        [ $# -ge 2 ] || die "--mtu needs a value"; mtu=$2; shift 2 ;;
      --probe-mtu)  do_probe=1; shift ;;
      --check-cover) do_cover=1; shift ;;
      --set-mtu)    [ $# -ge 2 ] || die "--set-mtu needs a value"; set_mtu=$2; shift 2 ;;
      --set-ip)     do_set_ip=1; shift ;;
      --bench-mb)   [ $# -ge 2 ] || die "--bench-mb needs a value"; BENCH_MB=$2; shift 2 ;;
      --bench)      bench=1; shift ;;
      --upgrade)    do_upgrade=1; shift ;;
      --only)       [ $# -ge 2 ] || die "--only needs a value"; only=$2; shift 2 ;;
      --swap-binary) swap_binary=1; shift ;;
      --no-bbr-persist) no_bbr_persist=1; shift ;;
      --prune-logs) do_prune=1; shift ;;
      --status)     do_status=1; shift ;;
      --min-rev)
        [ $# -ge 2 ] || die "--min-rev needs a number"
        case "$2" in ''|0*|*[!0-9]*) die "--min-rev must be a positive integer: $2" ;; esac
        if [ "$SCRIPT_REV" -lt "$2" ]; then
          die "ww-install.sh on this box is too old (rev $SCRIPT_REV, need rev $2); update ww-install.sh first"
        fi
        shift 2 ;;
      --dry-run)    dry=1; shift ;;
      -h|--help)    usage; exit 0 ;;
      *)            die "unknown argument: $1  (try --help)" ;;
    esac
  done
}

# Menu

reset_state() {
  role="" slug="" peer="" port="" kind="" proto="" ssrc="" sdst="" pass="" bin="" net=""
  local_ip="" reality="" encrypt="" pkt_encrypt="" users_port="" users_addr="" exit_target="" cover="" sni=""
  cli_set_users_port=0 cli_set_users_addr=0 cli_set_exit=0 updating_existing=0
  NP_PORT="" NP_USERS_PORT="" NP_USERS_ADDR="" NP_EXIT=""
  NI_PEER="" NI_LOCAL_IP=""
  carrier_spec="" workers="" opaque="" mtu="" mtu_probed=0 set_mtu="" do_set_ip=0 do_probe=0 do_cover=0 bench=0 BENCH_MB=20 do_upgrade=0 do_prune=0 do_status=0
  installed_ww_version="" ww_version="" bin_sha="" resolved_bin=""
  only="" swap_binary=0 no_bbr_persist=0 cfg_installed=0
  SLUG="" INDEX="" TUN="" NET="" DIR="" UNIT="" WW_WORKERS="" MIN_UNUSED="" MQ="" MTU=""
}

dry_print() {
  local nodes="" tmpn=""
  say "----- $DIR/core.json -----"; core_tune_set; core_json
  say "----- $DIR/nodes.json -----"
  if [ "$role" = entry ]; then nodes=$(entry_nodes); else nodes=$(exit_nodes); fi
  if [ "$bench" != 1 ] && [ -f "$DIR/nodes.json" ]; then
    if { [ "$role" = entry ] && [ "$cli_set_users_port" = 0 ] && [ "$cli_set_users_addr" = 0 ]; } \
       || { [ "$role" = exit ] && [ "$cli_set_exit" = 0 ]; }; then
      tmpn=$(mktemp)
      printf '%s\n' "$nodes" > "$tmpn"
      preserve_nodes_ports "$DIR/nodes.json" "$tmpn" "$role"
      nodes=$(cat "$tmpn")
      rm -f "$tmpn"
    fi
  fi
  printf '%s\n' "$nodes"
  say "----- $TEMPLATE -----"; unit_file
  say "----- $UNITDIR/waterwall@$SLUG.service.d/tun.conf -----"; dropin_file
  say "----- $DIR/install.conf -----"
  say "slug=$SLUG index=$INDEX tun=$TUN net=$NET role=$role peer=$peer port=$port carrier=$kind proto=$proto"
  say "ssrc=$ssrc sdst=$sdst pass=$pass local_ip=$local_ip users_addr=${users_addr:-127.0.0.1} users_port=$users_port exit_target=$exit_target"
  say "cover=$cover sni=$sni reality=$reality encrypt=$encrypt pkt_encrypt=${pkt_encrypt:-off} ww_version=v$(cfg_version)"
}

# When --name names an existing managed tunnel, pre-fill unset parameters from its
# install.conf so a layer or setting can be changed from the CLI without retyping the pair.
preload_existing_tunnel() {   # install.conf path
  local f=$1 k v s_carrier="" s_proto="" s_sni="" s_cover="" s_pkt="" new_kind="" nf=""
  local cli_sni=$sni cli_reality=$reality cli_encrypt=$encrypt cli_mtu=$mtu
  local cli_carrier=$carrier_spec cli_ssrc=$ssrc cli_sdst=$sdst cli_pkt=$pkt_encrypt cli_opaque=$opaque
  local cli_port=$port cli_users_port=$users_port cli_users_addr=$users_addr cli_exit_target=$exit_target
  [ -f "$f" ] || return 0
  while IFS='=' read -r k v; do
    case "$k" in
      role|peer|port|ssrc|sdst|pass|local_ip|users_port|users_addr|exit_target|reality|encrypt|workers|opaque|mtu)
        if [ -z "${!k:-}" ]; then printf -v "$k" '%s' "$v"; fi ;;
      pkt_encrypt) s_pkt=$v; if [ -z "$pkt_encrypt" ] && [ -z "$cli_reality" ] && [ -z "$cli_encrypt" ]; then pkt_encrypt=$v; fi ;;
      carrier) s_carrier=$v ;;
      proto)   s_proto=$v ;;
      sni)     s_sni=$v ;;
      cover)   s_cover=$v ;;
    esac
  done < "$f"
  [ -n "$cli_port" ] || is_port "$port" || port=""
  [ -n "$cli_users_port" ] || is_port "$users_port" || users_port=""
  [ -n "$cli_users_addr" ] || is_ipv4 "$users_addr" || users_addr=""
  [ -n "$cli_exit_target" ] || valid_hostport "$exit_target" || exit_target=""
  nf="$(dirname "$f")/nodes.json"
  if [ -f "$nf" ]; then
    read_nodes_ports "$nf"
    [ -n "$cli_port" ] || [ -z "$NP_PORT" ] || port=$NP_PORT
    if [ "$role" = entry ]; then
      [ -n "$cli_users_port" ] || [ -z "$NP_USERS_PORT" ] || users_port=$NP_USERS_PORT
      [ -n "$cli_users_addr" ] || [ -z "$NP_USERS_ADDR" ] || users_addr=$NP_USERS_ADDR
    elif [ "$role" = exit ]; then
      [ -n "$cli_exit_target" ] || [ -z "$NP_EXIT" ] || exit_target=$NP_EXIT
    fi
  fi
  if [ -z "$carrier_spec" ] && [ -n "$s_carrier" ]; then
    if [ "$s_carrier" = raw ]; then carrier_spec=$s_proto; else carrier_spec=$s_carrier; fi
  fi
  if [ -n "$cli_carrier" ]; then
    case "$cli_carrier" in
      tcp|udp|enet|gns|rtmp|ping|ping6|ping6-6in4|6in4)
        new_kind=$cli_carrier
        [ "$new_kind" != 6in4 ] || new_kind=ping6-6in4
        ;;
      *) new_kind=raw ;;
    esac
    if [ "$new_kind" != raw ]; then
      [ -n "$cli_ssrc" ] || ssrc=""
      [ -n "$cli_sdst" ] || sdst=""
    fi
    if ! is_ping_kind "$new_kind"; then
      [ -n "$cli_opaque" ] || opaque=""
    fi
    if ! is_tun_kind "$new_kind"; then
      [ -n "$cli_pkt" ] || pkt_encrypt=off
    fi
  fi
  if [ -z "$sni" ]; then sni=$s_sni; fi
  if [ -z "$cover" ] && { [ -z "$cli_sni" ] || [ "$cli_sni" = "$s_sni" ]; }; then cover=$s_cover; fi
  if [ "$cli_reality" = on ] && [ -z "$cli_encrypt" ]; then encrypt=off; fi
  if [ "$s_pkt" = on ] && [ "${pkt_encrypt:-off}" != on ] && [ -z "$cli_mtu" ] && [ "$mtu" = 1340 ]; then mtu=""; fi
}

run_flow() {
  local named=0
  [ -z "$slug" ] || named=1
  if [ -n "$slug" ] && [ "$bench" != 1 ] && [ -f "$BASE/$slug/install.conf" ]; then
    updating_existing=1
    preload_existing_tunnel "$BASE/$slug/install.conf"
  fi
  if [ -z "$role" ]; then
    local s
    s=$(ask "Which side? 1) entry 2) exit" "1")
    case "$s" in
      1|entry)   role=entry ;;
      2|exit) role="exit" ;;
      *) die "not a choice: $s" ;;
    esac
  fi

  collect
  resolve_defaults

  if [ "$dry" = 1 ]; then dry_print; return 0; fi

  if is_tun_kind; then check_raw_prereqs; fi
  cover_gate "$named"
  preflight
  install_all
  if [ "$bench" = 1 ]; then
    if [ "$role" = entry ]; then bench_run; else bench_sink; fi
    return 0
  fi
  report
}

clear_screen() {
  if [ -t 1 ]; then printf '\033[2J\033[H'; fi
}

banner() {
  say "${C_CY} __      __ ___ _____ ___ ___   __      __ ___ _   _   ${C_RST}"
  say "${C_CY} \ \    / // _ |_   _| __| _ \  \ \    / // _ | | | |  ${C_RST}"
  say "${C_CY}  \ \/\/ // __ \ | | | _||   /   \ \/\/ // __ | |_| |_ ${C_RST}"
  say "${C_CY}   \_/\_/ /_/ \_\|_| |___|_|_\    \_/\_/ /_/ \_|____|____|${C_RST}"
  say " Installer: $INSTALLER_VERSION ($SCRIPT_ID)  •  Core: WaterWall $WW_VERSION"
  say "------------------------------------------------------------"
}

# Lock per CLI run or menu action (not the idle menu); the fd closes with the subshell.
take_lock() {
  command -v flock >/dev/null 2>&1 || return 0
  { exec 9>/run/ww-install.lock; } 2>/dev/null || return 0   # braces: a bare exec 2>/dev/null would mute the shell for good
  flock -n 9 || die "another ww-install is busy on this box right now (ps -eo args | grep ww-install); try again when it finishes"
}

# Run menu actions in a subshell (without || on it, so errexit stays active) and pause before redrawing.
menu_do() {
  local rc=0 was_e=0
  case $- in *e*) was_e=1 ;; esac
  set +e
  ( set -e; take_lock; "$@" )
  rc=$?
  [ "$was_e" = 0 ] || set -e
  if [ "$rc" != 0 ]; then say "${C_YE}(returned with exit $rc; the message above says why)${C_RST}"; fi
  printf 'Press Enter to continue...' >&2
  read -r _ || true
  say ""
}

menu_add() { reset_state; run_flow; }
menu_remove() { if pick_tunnel; then remove_tunnel; else remove_foreign; fi; }
menu_edit() { pick_tunnel && edit_config; }
menu_pairing() { pick_tunnel && pairing; }

tunnel_mgmt_menu() {
  local c
  while :; do
    clear_screen
    banner
    say "${C_CY}── Tunnel Management ───────────────────────────────────────${C_RST}"
    say " 1) Add a new tunnel"
    say " 2) Remove a tunnel"
    say " 3) Edit a tunnel's config"
    say " 4) Adopt an unmanaged install"
    say " 5) Command for the other server"
    say " 6) Check the path MTU to a peer"
    say " 7) Check a Reality cover site"
    say " 0) Back to main menu"
    say "------------------------------------------------------------"
    printf '%s[-]%s Choose [0-7]: ' "$C_CY" "$C_RST" >&2
    c=""
    read -r c || { say ""; return 0; }
    case "$c" in
      1|add)     menu_do menu_add ;;
      2|remove)  menu_do menu_remove ;;
      3|edit)    menu_do menu_edit ;;
      4|adopt)   menu_do adopt_foreign ;;
      5|pairing) menu_do menu_pairing ;;
      6|mtu)     menu_do menu_probe_mtu ;;
      7|cover)   menu_do menu_cover_check ;;
      0|back|q)  return 0 ;;
      "")        ;;
      *)         say "not a choice: $c"; sleep 1 ;;
    esac
  done
}

menu_loop() {
  local c
  while :; do
    clear_screen
    banner
    say " 1) Tunnel Management"
    say " 2) Status"
    say " 3) Log"
    say " 4) Core Upgrade"
    say " 0) Exit"
    say "------------------------------------------------------------"
    printf '%s[-]%s Choose [0-4]: ' "$C_CY" "$C_RST" >&2
    c=""
    read -r c || { say ""; return 0; }
    case "$c" in
      1|mgmt|manage) tunnel_mgmt_menu ;;   # no ( ) || true: it would switch errexit off inside menu_do
      2|status)      ( live_dashboard 0 ) || true ;;
      3|log)         ( pick_tunnel && show_log ) || true ;;
      4|upgrade)     menu_do upgrade_configs ;;
      0|exit|q)      clear_screen; say "bye."; return 0 ;;
      "")            ;;
      *)             say "not a choice: $c"; sleep 1 ;;
    esac
  done
}

ask_carrier() {
  local m s
  say "    Carrier mode:"
  say "      1) Standard (TCP / UDP)"
  say "      2) Raw IP"
  m=$(ask "Select mode" "1")
  case "$m" in
    1|standard|tcp|udp|enet|gns|rtmp)
      say "    Protocol:"
      say "      1) TCP"
      say "      2) UDP       (KCP)"
      say "      3) ENet      (UDP, v1.6+)"
      say "      4) GNS       (Steam UDP, v1.6+)"
      say "      5) RTMP      (TCP, v1.6+)"
      s=$(ask "Select protocol" "1")
      case "$s" in
        1|tcp)  carrier_spec=tcp ;;
        2|udp)  carrier_spec=udp ;;
        3|enet) carrier_spec=enet ;;
        4|gns)  carrier_spec=gns ;;
        5|rtmp) carrier_spec=rtmp ;;
        *) die "invalid protocol: $s" ;;
      esac
      ;;
    2|raw|ping|ping6|ping6-6in4|6in4)
      say "    Raw Protocol:"
      say "      1) ESP        (proto 50)"
      say "      2) GRE        (proto 47)"
      say "      3) ICMP echo  (Ping, proto 1)"
      say "      4) Ping6      (proto 58, v1.6+)"
      say "      5) Ping6 6in4 (proto 41, v1.6+)"
      say "      6) ICMP       (proto 1)"
      say "      7) L2TP       (proto 115)"
      say "      8) SCTP       (proto 132)"
      say "      9) AH         (proto 51)"
      say "     10) IPIP       (proto 4)"
      say "     11) Custom protocol number (0-255)"
      s=$(ask "Select protocol" "1")
      case "$s" in
        1|esp)             carrier_spec=esp ;;
        2|gre)             carrier_spec=gre ;;
        3|ping)            carrier_spec=ping ;;
        4|ping6)           carrier_spec=ping6 ;;
        5|ping6-6in4|6in4) carrier_spec=ping6-6in4 ;;
        6|icmp)            carrier_spec=icmp ;;
        7|l2tp)            carrier_spec=l2tp ;;
        8|sctp)            carrier_spec=sctp ;;
        9|ah)              carrier_spec=ah ;;
        10|ipip)           carrier_spec=4 ;;
        11|custom)
          s=$(ask "Protocol number (0-255, not 6 or 17)" "")
          valid_proto "$s" || die "not a usable protocol number: $s"
          carrier_spec=$s ;;
        *) die "carrier must be tcp, udp, enet, gns, rtmp, ping, ping6, ping6-6in4, esp, gre, icmp, ah, sctp, l2tp, ipip or a number" ;;
      esac
      ;;
    *) die "invalid carrier mode: $m" ;;
  esac
}

ask_spoof() {
  local s prompted=0
  if [ -n "$ssrc" ] || [ -n "$sdst" ]; then
    [ -n "$carrier_spec" ] || carrier_spec=esp
  fi
  if [ -z "$carrier_spec" ]; then
    prompted=1
    ask_carrier
  fi
  resolve_carrier

  if [ "$prompted" = 1 ] && [ "$bench" != 1 ] && [ -z "$slug" ] && is_raw && [ -z "$net" ]; then
    local cand_net sub_in
    cand_net=$(find_free_tun_subnet)
    sub_in=$(ask "TUN subnet" "$cand_net.0/24")
    net="${sub_in%%/*}"
    case "$net" in *.*.*.*) net="${net%.*}" ;; esac
    is_ipv4 "$net.1" || die "invalid TUN subnet: $sub_in"
  fi

  if is_tun_kind; then
    is_ipv4 "$peer" || die "--carrier $kind requires an IPv4 --peer: $peer"
  fi
  if is_ping_kind; then
    # Ping/Ping6 nodes speak from and to real addresses; nothing is forged.
    if [ -n "$ssrc" ] || [ -n "$sdst" ]; then die "the $kind carrier names real addresses and cannot forge"; fi
    if [ -z "$local_ip" ]; then local_ip=$(detect_local_ip); fi
    if [ -z "$local_ip" ] && [ "$prompted" = 1 ]; then
      local_ip=$(ask "This box's public IP" "")
    fi
    [ -n "$local_ip" ] || die "cannot detect this box's public IP; pass --local-ip <IP>"
    is_ipv4 "$local_ip" || die "this box's public IP is not an IPv4 address: $local_ip"
    return 0
  fi
  if ! is_raw; then
    if [ -z "$local_ip" ]; then local_ip=$(detect_peer_local_ip); fi
    if [ -n "$local_ip" ]; then
      if is_ipv6 "$peer"; then
        is_ipv6 "$local_ip" || die "--local-ip must be an IPv6 address to match --peer: $local_ip"
      else
        is_ipv4 "$local_ip" || die "--local-ip must be an IPv4 address: $local_ip"
      fi
    fi
    return 0
  fi
  if [ "$prompted" = 0 ]; then
    if [ -z "$local_ip" ]; then local_ip=$(detect_local_ip); fi
    if [ -n "$local_ip" ]; then
      is_ipv4 "$local_ip" || die "this box's public IP is not an IPv4 address: $local_ip"
    elif needs_local_ip; then
      die "cannot detect this box's public IP; pass --local-ip <IP>"
    fi
    return 0
  fi
  if [ -z "$local_ip" ]; then
    local_ip=$(detect_local_ip)
    local_ip=$(ask "This box's public IP" "$local_ip")
    if [ -n "$local_ip" ]; then
      is_ipv4 "$local_ip" || die "this box's public IP is not an IPv4 address: $local_ip"
    elif needs_local_ip; then
      die "cannot detect this box's public IP; pass --local-ip <IP>"
    fi
  fi
  s=$(ask "Enable IP address spoofing? (y/N)" "n")
  case "$s" in
    y|Y|yes|YES)
      if [ -z "$ssrc" ]; then
        say "    Source this box forges on its carrier packets. Your provider must let you send it."
        say "    Blank = this box's real address."
        ssrc=$(ask "Spoof source IP" "$ssrc")
      fi
      if [ -n "$ssrc" ]; then is_ipv4 "$ssrc" || die "spoof source is not an IPv4 address: $ssrc"; fi
      if [ -z "$sdst" ]; then
        say "    Source the other box forges when sending here; this box captures it."
        say "    Blank = the other box's real address."
        sdst=$(ask "Spoof destination IP" "$sdst")
      fi
      if [ -n "$sdst" ]; then is_ipv4 "$sdst" || die "spoof destination is not an IPv4 address: $sdst"; fi
      ;;
    *)
      ssrc=""; sdst=""
      ;;
  esac
}

ask_layers() {
  local s
  if [ -z "$reality" ]; then
    s=$(ask "Enable Reality?" "y")
    case "$s" in n|N|no|NO) reality=off ;; *) reality=on ;; esac
  fi
  if [ "$reality" = on ]; then
    if [ -z "$sni" ]; then
      sni=$(ask "SNI domain (a TLS 1.3 website the entry box can reach)" "${WW_SNI:-}")
      [ -n "$sni" ] || die "Reality needs an SNI domain (--sni NAME), or use --reality off"
    fi
    [ -n "$cover" ] || cover=${WW_COVER:-}
    if [ -z "$cover" ] && [ "$role" = entry ]; then
      local rip
      rip=$(lookup_ipv4 "$sni" || true)
      if [ -n "$rip" ]; then
        cover="$rip:443"
      else
        cover=$(ask "Cover HOST:PORT (could not resolve $sni)" "")
      fi
    fi
  fi
  if [ "$reality" = off ] && [ -z "$encrypt" ]; then
    s=$(ask "Add an encryption layer instead (AEAD, pre-shared password)? (y/N)" "n")
    case "$s" in y|Y|yes|YES) encrypt=on ;; *) encrypt=off ;; esac
  fi
  [ -n "$encrypt" ] || encrypt=off
  if [ -z "$pkt_encrypt" ] && [ "$reality" = off ] && [ "$encrypt" = off ] \
     && is_tun_kind && ver_ge "$(cfg_version)" 1.5.3; then
    say "    Packet encryption hides the carried data on the wire: XChaCha20-Poly1305 on every"
    say "    packet, +40 bytes each (tun MTU 1340) with per-packet CPU overhead."
    s=$(ask "Encrypt the carrier packets? (y/N)" "n")
    case "$s" in
      y|Y|yes|YES)
        pkt_encrypt=on
        if [ "$mtu_probed" = 1 ]; then
          case "$mtu" in
            ''|0*|*[!0-9]*) ;;
            *) mtu=$((mtu - 40)); [ "$mtu" -ge 576 ] || mtu=576 ;;
          esac
        fi
        ;;
      *) pkt_encrypt=off ;;
    esac
  fi
  if [ "$reality" = off ] && [ "$encrypt" = off ] && [ "${pkt_encrypt:-off}" != on ]; then
    say "    No Reality and no encryption: the tunnel carries plaintext."
  fi
}

ask_service_ports() {
  local sp="" u="" e=""
  if [ -z "$users_port" ] && [ -z "$exit_target" ]; then
    sp=$(ask "Service port (Enter = 21112, 'rand' for random, or users:exit)" "21112")
    case "$sp" in
      rand|RAND|random)
        u=$(random_port)
        users_port=$u
        exit_target="127.0.0.1:$u"
        ;;
      *:*|*=* )
        u="${sp%%[:=]*}"
        e="${sp#*[:=]}"
        case "$e" in
          *:*) exit_target="$e" ;;
          *)   exit_target="127.0.0.1:$e" ;;
        esac
        is_port "$u" || die "users port must be 1-65535: $u"
        users_port=$u
        ;;
      *)
        is_port "$sp" || die "service port must be 1-65535: $sp"
        users_port=$sp
        exit_target="127.0.0.1:$sp"
        ;;
    esac
  fi
  if [ "$role" = entry ] && [ -z "$users_addr" ]; then
    sp=$(ask "Users connect from 1) this box only (127.0.0.1)  2) anywhere (0.0.0.0, clients dial this box directly)" "1")
    case "$sp" in
      2|0.0.0.0|anywhere) users_addr=0.0.0.0 ;;
      *) users_addr=127.0.0.1 ;;
    esac
  fi
}

collect() {
  local cand n cand_port peer_label
  peer_label="Exit IP"
  [ "$role" = exit ] && peer_label="Entry IP"
  [ -n "$peer" ] || peer=$(ask "$peer_label" "")
  peer=$(strip_ip_brackets "$peer")
  [ -n "$peer" ] || die "--peer is required"
  is_ip "$peer" || die "--peer must be an IPv4 or IPv6 address: $peer"

  if [ "$bench" = 1 ]; then
    # the carrier is the thing under test; ports and layers come from bench defaults
    ask_spoof
  else
    cand_port=$(random_port)
    [ -n "$port" ] || port=$(ask "Tunnel port (Enter = random free port)" "$cand_port")
    is_port "$port" || die "tunnel port must be 1-65535: $port"
    ask_spoof
    if [ -z "$slug" ] && [ -z "$mtu" ] && [ -t 0 ] && [ "$dry" != 1 ] && is_tun_kind; then
      ask_mtu_check
    fi
    # a named run (a pasted pairing command, or a re-run of an existing tunnel) keeps
    # its layers, ports and listen address; prompting would put the defaults over them
    if [ -z "$slug" ]; then
      ask_layers
      ask_service_ports
    fi
  fi

  if [ -z "$pass" ]; then
    if [ "$bench" = 1 ]; then pass=$(gen_secret)
    elif [ "$role" = entry ]; then pass=$(ask "Secret (Enter = generate one)" "")
    else pass=$(ask "Secret (paste it from the other end, Enter = generate)" ""); fi
    if [ -z "$pass" ]; then pass=$(gen_secret); fi
  fi
  case "$pass" in *[!A-Za-z0-9]*) die "secret must be letters and digits only, so it survives copy-paste";; esac
  [ "${#pass}" -le 32 ] || die "secret must be 32 characters or fewer"

  if [ "$bench" = 1 ]; then
    [ -n "$slug" ] || slug="bench-$(carrier_slug)"
    say "    benchmark tunnel: $slug (carrier only, no Reality, no encryption)"
  else
    if [ -z "$slug" ]; then
      local psfx
      psfx=$(peer_slug_suffix "$peer")
      cand="$role-$psfx"
      n=2
      while slug_taken "$cand"; do
        cand="$role-$psfx-$n"
        n=$((n + 1))
      done
      slug=$(ask "Tunnel name (a-z 0-9 -, max 15)" "$cand")
    fi
  fi
}

valid_hostport() {
  case "${1:-}" in ''|*:*:*) return 1 ;; *:*) ;; *) return 1 ;; esac
  case "${1%%:*}" in ''|-*|*[!A-Za-z0-9.-]*) return 1 ;; esac
  is_port "${1##*:}"
}
check_hostport() {
  valid_hostport "$1" || die "$2 must be HOST:PORT, got: $1"
}

needs_local_ip() { is_raw && [ -z "$ssrc" ]; }

# Resolve and validate

resolve_carrier() {
  case "$carrier_spec" in
    tcp)  kind=tcp; proto="" ;;
    udp)  kind=udp; proto="" ;;
    enet) kind=enet; proto="" ;;
    gns)  kind=gns; proto="" ;;
    rtmp) kind=rtmp; proto="" ;;
    ping) kind=ping; proto="" ;;
    ping6) kind=ping6; proto="" ;;
    ping6-6in4|6in4) kind=ping6-6in4; proto="" ;;
    esp)  kind=raw; proto=50 ;;
    gre)  kind=raw; proto=47 ;;
    icmp) kind=raw; proto=1 ;;
    ah)   kind=raw; proto=51 ;;
    sctp) kind=raw; proto=132 ;;
    l2tp) kind=raw; proto=115 ;;
    ipip) kind=raw; proto=4 ;;
    *)
      if valid_proto "$carrier_spec"; then kind=raw; proto=$carrier_spec
      else die "carrier must be tcp, udp, enet, gns, rtmp, ping, ping6, ping6-6in4 or a protocol number other than 6 and 17: $carrier_spec"; fi ;;
  esac
}

proto_label() {
  local p=${1:-$proto}
  case "$p" in
    50) echo esp ;; 47) echo gre ;; 1) echo icmp ;; 51) echo ah ;;
    132) echo sctp ;; 115) echo l2tp ;; 4) echo ipip ;; *) echo "proto-$p" ;;
  esac
}

carrier_slug() { if is_raw; then proto_label; else printf '%s' "$kind"; fi; }

# the value --carrier accepts: a name, or the bare number for an unnamed protocol
carrier_arg() {
  if is_raw; then
    case "$proto" in 50|47|1|51|132|115) proto_label ;; *) printf '%s' "$proto" ;; esac
  else
    printf '%s' "$kind"
  fi
}

# Ping/Ping6 wire v2/v3 derive the inner tun /24 from the pair so both ends agree
# without allocating an index.
ping_net() {
  local en=${local_ip:-} ex=${peer:-} sum
  if [ "$role" = exit ]; then en=${peer:-}; ex=${local_ip:-}; fi
  if [ "$kind" = ping ]; then
    sum=$(printf '%s-%s-%s' "$en" "$ex" "${port:-2053}" | cksum | awk '{print $1}')
  else
    sum=$(printf '%s-%s-%s-%s' "$en" "$ex" "${port:-2053}" "$kind" | cksum | awk '{print $1}')
  fi
  printf '172.32.%s' "$((10 + sum % 241))"
}

resolve_defaults() {
  [ -n "$carrier_spec" ] || carrier_spec=tcp
  resolve_carrier
  if is_tun_kind && ! is_ipv4 "$peer"; then
    die "--carrier $kind requires an IPv4 --peer: $peer"
  fi

  case "$kind" in
    enet|gns|rtmp|ping6|ping6-6in4)
      ver_ge "$(cfg_version)" 1.6.0 || die "--carrier $kind needs WaterWall 1.6.0 or newer" ;;
  esac
  if is_tun_kind && is_ipv6 "${peer:-}"; then
    die "$kind requires an IPv4 peer (current peer is IPv6: $peer; update IPs via Edit -> 4 first)"
  fi

  # the tun MTU is the whole packet the carrier sends (raw carriers add no header,
  # ping adds 10 bytes, ping6 direct 9, ping6 6in4 49)
  case "$pkt_encrypt" in ''|off) pkt_encrypt=off ;; on) ;; *) die "--pkt-encrypt takes on or off: $pkt_encrypt" ;; esac
  if [ "$pkt_encrypt" = on ]; then
    is_tun_kind || die "--pkt-encrypt needs a raw or ping carrier ($kind carries no packets to encrypt)"
    ver_ge "$(cfg_version)" 1.5.3 || die "--pkt-encrypt needs WaterWall 1.5.3 or newer"
    [ "$bench" != 1 ] || die "--bench measures the bare carrier; leave --pkt-encrypt off"
  fi
  # Packet encryption adds 40 bytes (24B nonce + 16B tag); 6in4 adds 40+ bytes.
  # Paths that police ICMP types 0/3/5/8/11 can corrupt swapped ports whose high byte hits them.
  if is_raw && [ "$proto" = 1 ] && is_port "$port"; then
    case $((port / 256)) in
      0|3|5|8|11) say "${C_YE}warning${C_RST}: carrier port $port reads as ICMP type $((port / 256)) on the wire; a path that polices ICMP can corrupt it. Pick another port (for example 4415)." ;;
    esac
  fi
  case "$mtu" in '' ) ;; 0*|*[!0-9]*) die "--mtu must be a whole number: $mtu" ;; esac
  MTU=${mtu:-$(default_mtu)}
  if [ "$MTU" -lt 576 ] || [ "$MTU" -gt 1500 ]; then die "--mtu must be 576..1500: $MTU"; fi

  case "${workers:-0}" in ''|0?*|*[!0-9]*) die "--workers must be 0 or a whole number: $workers" ;; esac
  WW_WORKERS=${workers:-0}
  [ "$WW_WORKERS" -gt 0 ] || WW_WORKERS=$(nproc 2>/dev/null || echo 1)
  case "$WW_WORKERS" in ''|0*|*[!0-9]*) WW_WORKERS=1 ;; esac
  if [ "$WW_WORKERS" -lt 1 ] || [ "$WW_WORKERS" -gt 64 ]; then die "--workers must be 1..64"; fi
  case "$opaque" in
    ""|prefix|peer|spread|auto) ;;
    *) die "--opaque must be prefix, peer, spread or auto: $opaque" ;;
  esac
  if [ -n "$opaque" ] && ! ver_ge "$(cfg_version)" 1.5.3; then die "--opaque needs WaterWall 1.5.3 or newer"; fi
  # the reverse client keeps minimum-unused sockets per worker
  MIN_UNUSED=$((64 / WW_WORKERS))
  [ "$MIN_UNUSED" -ge 1 ] || MIN_UNUSED=1
  # one capture queue per worker only pays off with more than one worker; on a
  # single core it adds a second NFQUEUE rule per capture range for nothing
  if [ "$WW_WORKERS" -gt 1 ]; then MQ=true; else MQ=false; fi

  case "$BENCH_MB" in ''|0*|*[!0-9]*) die "--bench-mb must be a whole number: $BENCH_MB" ;; esac
  if [ "$BENCH_MB" -lt 1 ] || [ "$BENCH_MB" -gt 2000 ]; then die "--bench-mb must be 1..2000"; fi

  case "$reality" in ''|on) reality=on ;; off) ;; *) die "--reality takes on or off: $reality" ;; esac
  case "$encrypt" in ''|off) encrypt=off ;; on) ;; *) die "--encrypt takes on or off: $encrypt" ;; esac

  if [ "$bench" = 1 ]; then
    # nothing but the carrier: no Reality, no encryption, ports out of the way
    reality=off; encrypt=off; users_addr=127.0.0.1
    [ -n "$port" ] || port=$(free_port 9050)
    is_port "$port" || die "tunnel port must be 1-65535: $port"
    if [ "$role" = entry ]; then
      [ -n "$users_port" ] || users_port=$(free_port 9100)
    else
      [ -n "$exit_target" ] || exit_target="127.0.0.1:$(free_port 9200)"
    fi
  fi

  # users port: keep it across updates, otherwise pick a free one nobody has to think about
  local _up="" _ex="" _ua=""
  if [ -z "$users_port" ] && [ -f "$BASE/$slug/install.conf" ]; then
    _up=$(conf_get "$BASE/$slug/install.conf" users_port)
    if is_port "$_up"; then users_port=$_up; fi
  fi
  if [ -z "$exit_target" ] && [ -f "$BASE/$slug/install.conf" ]; then
    _ex=$(conf_get "$BASE/$slug/install.conf" exit_target)
    if valid_hostport "$_ex"; then exit_target=$_ex; fi
  fi
  # a public users listener (0.0.0.0) has to survive a re-run: rewriting it to
  # loopback cuts every client that connects to this box directly
  if [ -z "$users_addr" ] && [ -f "$BASE/$slug/install.conf" ]; then
    _ua=$(conf_get "$BASE/$slug/install.conf" users_addr)
    if is_ipv4 "$_ua"; then users_addr=$_ua; fi
  fi
  [ -n "$users_addr" ] || users_addr=127.0.0.1
  is_ipv4 "$users_addr" || die "--users-addr must be an IPv4 address (127.0.0.1 or 0.0.0.0): $users_addr"
  [ -n "$users_port" ] || users_port=21112
  [ -n "$exit_target" ] || exit_target="127.0.0.1:$users_port"
  [ -n "$sni" ]   || sni=${WW_SNI:-}
  [ -n "$cover" ] || cover=${WW_COVER:-}
  if [ "$reality" = on ] && [ -z "$sni" ]; then
    die "Reality needs --sni NAME: a TLS 1.3 website the entry box can reach (or --reality off)"
  fi
  if [ -z "$cover" ] && [ -n "$sni" ]; then
    local rip=""
    if [ "$role" = entry ] && [ "$reality" = on ] && [ "$bench" != 1 ]; then
      rip=$(resolve_domain_ip "$sni")
    else
      rip=$(lookup_ipv4 "$sni" || true)
    fi
    [ -z "$rip" ] || cover="$rip:443"
  fi

  is_port "$users_port" || die "users port must be 1-65535: $users_port"
  check_hostport "$exit_target" "exit address"
  [ -z "$cover" ] || check_hostport "$cover" "cover"
  case "$sni" in -*|*[!A-Za-z0-9.-]*) die "SNI must be a hostname: $sni" ;; esac

  valid_slug "$slug" || die "tunnel name must be a-z, 0-9 and '-', at most 15 chars: $slug"
  SLUG=$slug
  DIR=$BASE/$SLUG
  UNIT="waterwall@$SLUG.service"

  if [ -f "$DIR/install.conf" ]; then
    local old_carrier=""
    old_carrier=$(conf_get "$DIR/install.conf" carrier)
    INDEX=$(conf_get "$DIR/install.conf" index)
    TUN=$(conf_get "$DIR/install.conf" tun)
    if [ -z "$net" ] && [ "$old_carrier" = "$kind" ]; then
      net=$(conf_get "$DIR/install.conf" net)
    fi
    say "    updating the existing tunnel $SLUG"
  fi
  if [ -n "$net" ]; then
    net="${net%%/*}"
    case "$net" in *.*.*.*) net="${net%.*}" ;; esac
    is_ipv4 "$net.1" || die "invalid --net subnet: $net"
  fi
  if is_tun_kind; then
    [ -n "$INDEX" ] || INDEX=$(next_index)
    [ -n "$TUN" ] || TUN=wwesp$INDEX
    if [ -n "$net" ]; then
      NET=$net
    elif is_ping_kind; then
      NET=$(ping_net)
    else
      NET=$(find_free_tun_subnet)
    fi
  else
    INDEX=""
    TUN=""
    NET=""
  fi
  # both ends derive the ping subnet from the pair, so it cannot be bumped locally;
  # a clash with another tunnel here is fixed by changing the port (it is hashed in)
  if is_tun_kind && tunnel_uses_net "$NET" "$SLUG"; then
    die "TUN subnet $NET.0/24 is already used by another tunnel here; use a different --net or change port"
  fi
  if [ "$dry" != 1 ] && is_tun_kind && live_tun_conflict; then
    die "pick another --name or free it first: $TUN / $NET.0/24 is not available on this box"
  fi

  if [ "$role" = entry ]; then
    if ! is_tun_kind && tunnel_uses_port "$port" "$SLUG"; then die "carrier port $port is used by another tunnel here"; fi
    if tunnel_uses_port "$users_port" "$SLUG"; then die "users port $users_port is used by another tunnel here"; fi
  fi
  if [ -n "$ssrc" ]; then is_ipv4 "$ssrc" || die "spoof source is not an IPv4 address: $ssrc"; fi
  if [ -n "$sdst" ]; then is_ipv4 "$sdst" || die "spoof destination is not an IPv4 address: $sdst"; fi
  if [ -n "$local_ip" ]; then
    if is_tun_kind || is_ipv4 "$peer"; then
      is_ipv4 "$local_ip" || die "--local-ip must be an IPv4 address: $local_ip"
    else
      is_ipv6 "$local_ip" || die "--local-ip must be an IPv6 address to match --peer: $local_ip"
    fi
  fi
  if { [ -n "$ssrc" ] || [ -n "$sdst" ]; } && ! is_raw; then
    die "$carrier_spec cannot forge addresses"
  fi
}

# Config generation
# Literals only: WaterWall substitutes $var$ only as a bare unquoted token.

# udp (TcpOverUdp/Kcp) sizes datagrams from misc.mtu (per-node mtu is ignored); non-udp carriers use 1500.
core_mtu() { if is_udp_kind; then printf '%s' "${MTU:-1380}"; else printf '1500'; fi; }

core_json() {
  # Leave file logs empty because stdout already goes to journald; unrotated file logs fill disk.
  cat <<EOF
{ "log": { "path": "log/",
    "core":     {"loglevel":"INFO",  "file":"", "console":true},
    "internal": {"loglevel":"WARN",  "file":"", "console":true},
    "network":  {"loglevel":"ERROR", "file":"", "console":true},
    "dns":      {"loglevel":"ERROR", "file":"", "console":true} },
  "misc": { "workers": $WW_WORKERS, "ram-profile": "server", "mtu": $(core_mtu), "try-enabling-bbr": true${CORE_TUNE:-}, "libs-path": "libs/" },
  "dns": { "domain-strategy": "prefer-ipv4" },
  "configs": ["nodes.json"] }
EOF
}

reality_server_json() {
  cat <<EOF
    { "name": "reality-server", "type": "RealityServer",
      "settings": { "destination": "dest-visitor", "password": "$pass",
                    "algorithm": "chacha20-poly1305", "kdf-iterations": 12000,
                    "sniffing-attempts": 8 },
      "next": "$1" },
EOF
}

enc_server_json() {
  cat <<EOF
    { "name": "enc-server", "type": "EncryptionServer",
      "settings": { "password": "$pass", "algorithm": "chacha20-poly1305",
                    "salt": "waterwall-encryption", "kdf-iterations": 12000 },
      "next": "$1" },
EOF
}

reality_client_json() {
  cat <<EOF
    { "name": "reality-client", "type": "RealityClient",
      "settings": { "sni": "$sni", "verify": true, "password": "$pass",
                    "algorithm": "chacha20-poly1305", "kdf-iterations": 12000 },
      "next": "$1" },
EOF
}

enc_client_json() {
  cat <<EOF
    { "name": "enc-client", "type": "EncryptionClient",
      "settings": { "password": "$pass", "algorithm": "chacha20-poly1305",
                    "salt": "waterwall-encryption", "kdf-iterations": 12000 },
      "next": "$1" },
EOF
}

# dotted-version compare: ver_ge A B is true when A >= B (a leading v is ignored)
ver_ge() { [ "$(printf '%s\n%s\n' "${1#v}" "${2#v}" | sort -V | head -1)" = "${2#v}" ]; }

# Resolve target binary version from --bin or resolved_bin, or $BIN when cfg_installed=1.
cfg_installed=0
cfg_version() {
  local v=""
  if [ -n "$bin" ] && [ -x "$bin" ]; then
    v=$(bin_version "$bin")
  elif [ -n "${resolved_bin:-}" ] && [ -x "$resolved_bin" ]; then
    v=$(bin_version "$resolved_bin")
  elif [ "$cfg_installed" = 1 ] && [ -x "$BIN" ]; then
    v=$(bin_version "$BIN")
  fi
  printf '%s\n' "${v:-${WW_VERSION#v}}"
}

# 1.6.3 started raising net.core.[rw]mem_max to 16 MiB at every start (misc.tcp-tune, on by default).
# WaterWall sets SO_RCVBUF itself, so that ceiling lets slow clients pin memory until the kernel
# enters TCP memory pressure. Keep the operator's limits: write "tcp-tune": false for 1.6.3+.
CORE_TUNE=""
core_tune_set() {
  CORE_TUNE=""
  if ver_ge "$(cfg_version)" 1.6.3; then CORE_TUNE=', "tcp-tune": false'; fi
}

# 1.6.3 removed UdpStatelessSocket and the old IpOverrider settings (direction/mode/ipv4): a chain
# that still has either one does not load. Names of the managed tunnels that do.
removed_nodes() {
  local f out=""
  for f in "$BASE"/*/nodes.json; do
    [ -f "$f" ] || continue
    if grep -q '"UdpStatelessSocket"' "$f" || { grep -q '"IpOverrider"' "$f" && grep -q '"direction"' "$f"; }; then
      out="$out $(basename "$(dirname "$f")")"
    fi
  done
  printf '%s' "${out# }"
}

# 1.5.4+ renamed TcpOverUdp{Client,Server} to Kcp{Client,Server}; wire protocol is unchanged.
udp_type() {   # Client | Server
  if ver_ge "$(cfg_version)" 1.5.4; then printf 'Kcp%s' "$1"; else printf 'TcpOverUdp%s' "$1"; fi
}
has_udp_nodes() { grep -qE '"(TcpOverUdp|Kcp)(Client|Server)"' "$1"; }

# 1.5.3+ supports capture-protocols allowlist [$1] so host ICMP stays untouched; older binaries use deny list.
cap_filter() {
  if ver_ge "$(cfg_version)" 1.5.3; then
    printf '"capture-protocols": [%s]' "$1"
  else
    printf '"dont-capture-protocols": [6, 17]'
  fi
}

# RawSocket steering for non-TCP/UDP packets: auto on legacy ping 1.5.3+, peer on 1.6+ with IpOverrider.
opq_field() {
  local m=$opaque def=${1:-auto}
  # measured +20..30 % on a two-core pair: the echo checksum at the start of the
  # payload scatters one flow across workers under the default; auto/peer keeps it whole
  if [ -z "$m" ] && ver_ge "$(cfg_version)" 1.5.3; then m=$def; fi
  [ -z "$m" ] || printf ', "opaque-flow-mode": "%s"' "$m"
}

# Packet mode (1.5.3+) requires opposite directions: entry RawSocket->Server, exit Tun->Client.
# $1 = node type, $2 = next node.
pkt_enc_node() {
  printf '    { "name": "carrier-enc", "type": "%s",\n      "settings": { "packet-mode": true, "algorithm": "xchacha20-poly1305",\n                    "password": "%s", "salt": "waterwall-packet" },\n      "next": "%s" },\n' "$1" "$pass" "$2"
}
pkt_on() { [ "${pkt_encrypt:-off}" = on ]; }

ping_node_meta() {
  PING_EXTRA=""
  case "$kind" in
    ping6)
      PING_PROTO=58; PING_TYPE="Ping6"; PING_EXTRA='"mode": "direct", ' ;;
    ping6-6in4)
      PING_PROTO=41; PING_TYPE="Ping6"
      if [ "$role" = entry ]; then
        PING_EXTRA='"mode": "ipv6-in-ipv4", "local-ipv6": "fd00:16::1", "peer-ipv6": "fd00:16::2", '
      else
        PING_EXTRA='"mode": "ipv6-in-ipv4", "local-ipv6": "fd00:16::2", "peer-ipv6": "fd00:16::1", '
      fi
      ;;
    *)
      PING_PROTO=1; PING_TYPE="Ping" ;;
  esac
}

# 1.6.0+ moves IP rewriting into IpOverrider and drops RawSocket bypass-conntrack.
ping_entry() {
  if ver_ge "$(cfg_version)" 1.6.0; then
    ping_node_meta
    cat <<EOF
    { "name": "carrier-in", "type": "RawSocket",
      "settings": { "capture-filter-mode": "source-ip", "capture-ips": ["$peer"],
                    $(cap_filter "$PING_PROTO"),
                    "multi-queue": $MQ$(opq_field peer) },
      "next": "carrier-addr" },
    { "name": "carrier-addr", "type": "IpOverrider",
      "settings": { "up":   { "source-ip": { "ipv4": "$NET.2" },    "dest-ip": { "ipv4": "$NET.1" } },
                    "down": { "source-ip": { "ipv4": "$local_ip" }, "dest-ip": { "ipv4": "$peer" } } },
      "next": "ping-server" },
    { "name": "ping-server", "type": "${PING_TYPE}Server",
      "settings": { ${PING_EXTRA}"identifier": "random", "sequence-start": 1 },
      "next": "$( pkt_on && echo carrier-enc || echo carrier-tun )" },
$( pkt_on && pkt_enc_node EncryptionServer carrier-tun )
    { "name": "carrier-tun", "type": "TunDevice",
      "settings": { "device-name": "$TUN", "device-ip": "$NET.1/24", "device-mtu": ${MTU:-$(default_mtu)} } },
EOF
    return 0
  fi
  cat <<EOF
    { "name": "carrier-in", "type": "RawSocket",
      "settings": { "capture-filter-mode": "source-ip", "capture-ips": ["$peer"],
                    $(cap_filter 1), "bypass-conntrack": true,
                    "multi-queue": $MQ$(opq_field) },
      "next": "ping-server" },
    { "name": "ping-server", "type": "PingServer",
      "settings": { "local-ipv4": "$local_ip", "peer-ipv4": "$peer",
                    "identifier": "random", "sequence-start": 1, "ttl": 64, "tos": 0 },
      "next": "$( pkt_on && echo carrier-enc || echo carrier-tun )" },
$( pkt_on && pkt_enc_node EncryptionServer carrier-tun )
    { "name": "carrier-tun", "type": "TunDevice",
      "settings": { "device-name": "$TUN", "device-ip": "$NET.1/24", "device-mtu": ${MTU:-1380} } },
EOF
}

ping_exit() {
  if ver_ge "$(cfg_version)" 1.6.0; then
    ping_node_meta
    cat <<EOF
    { "name": "carrier-tun", "type": "TunDevice",
      "settings": { "device-name": "$TUN", "device-ip": "$NET.2/24", "device-mtu": ${MTU:-$(default_mtu)} },
      "next": "$( pkt_on && echo carrier-enc || echo ping-client )" },
$( pkt_on && pkt_enc_node EncryptionClient ping-client )
    { "name": "ping-client", "type": "${PING_TYPE}Client",
      "settings": { ${PING_EXTRA}"identifier": "random", "sequence-start": 1 },
      "next": "carrier-addr" },
    { "name": "carrier-addr", "type": "IpOverrider",
      "settings": { "up":   { "source-ip": { "ipv4": "$local_ip" }, "dest-ip": { "ipv4": "$peer" } },
                    "down": { "source-ip": { "ipv4": "$NET.1" },    "dest-ip": { "ipv4": "$NET.2" } } },
      "next": "carrier-out" },
    { "name": "carrier-out", "type": "RawSocket",
      "settings": { "capture-filter-mode": "source-ip", "capture-ips": ["$peer"],
                    $(cap_filter "$PING_PROTO"),
                    "multi-queue": $MQ$(opq_field peer) } },
EOF
    return 0
  fi
  cat <<EOF
    { "name": "carrier-tun", "type": "TunDevice",
      "settings": { "device-name": "$TUN", "device-ip": "$NET.2/24", "device-mtu": ${MTU:-1380} },
      "next": "$( pkt_on && echo carrier-enc || echo ping-client )" },
$( pkt_on && pkt_enc_node EncryptionClient ping-client )
    { "name": "ping-client", "type": "PingClient",
      "settings": { "local-ipv4": "$local_ip", "peer-ipv4": "$peer",
                    "identifier": "random", "sequence-start": 1, "ttl": 64, "tos": 0 },
      "next": "carrier-out" },
    { "name": "carrier-out", "type": "RawSocket",
      "settings": { "capture-filter-mode": "source-ip", "capture-ips": ["$peer"],
                    $(cap_filter 1), "bypass-conntrack": true,
                    "multi-queue": $MQ$(opq_field) } },
EOF
}

raw_entry() {
  cat <<EOF
    { "name": "carrier-in", "type": "RawSocket",
      "settings": { "capture-filter-mode": "source-ip", "capture-ip": "${sdst:-$peer}",
                    $(cap_filter "$proto"), "multi-queue": $MQ },
      "next": "carrier-swap" },
    { "name": "carrier-swap", "type": "IpManipulator",
      "settings": { "protoswap-tcp": $proto }, "next": "carrier-addr" },
    { "name": "carrier-addr", "type": "IpOverrider",
      "settings": { "up":   { "source-ip": { "ipv4": "$NET.2" },          "dest-ip": { "ipv4": "$NET.1" } },
                    "down": { "source-ip": { "ipv4": "${ssrc:-$local_ip}" }, "dest-ip": { "ipv4": "$peer" } } },
      "next": "$( pkt_on && echo carrier-enc || echo carrier-tun )" },
$( pkt_on && pkt_enc_node EncryptionServer carrier-tun )
    { "name": "carrier-tun", "type": "TunDevice",
      "settings": { "device-name": "$TUN", "device-ip": "$NET.1/24", "device-mtu": ${MTU:-1380} } },
EOF
}

raw_exit() {
  if pkt_on; then
    # tun-first chain (see pkt_enc_node): the Client encrypts what the tun emits, so the
    # IpOverrider's up/down roles swap: up is now tun -> wire, down wire -> tun
    cat <<EOF
    { "name": "carrier-tun", "type": "TunDevice",
      "settings": { "device-name": "$TUN", "device-ip": "$NET.2/24", "device-mtu": ${MTU:-1380} },
      "next": "carrier-enc" },
$(pkt_enc_node EncryptionClient carrier-addr)
    { "name": "carrier-addr", "type": "IpOverrider",
      "settings": { "up":   { "source-ip": { "ipv4": "${ssrc:-$local_ip}" }, "dest-ip": { "ipv4": "$peer" } },
                    "down": { "source-ip": { "ipv4": "$NET.1" },          "dest-ip": { "ipv4": "$NET.2" } } },
      "next": "carrier-swap" },
    { "name": "carrier-swap", "type": "IpManipulator",
      "settings": { "protoswap-tcp": $proto }, "next": "carrier-in" },
    { "name": "carrier-in", "type": "RawSocket",
      "settings": { "capture-filter-mode": "source-ip", "capture-ip": "${sdst:-$peer}",
                    $(cap_filter "$proto"), "multi-queue": $MQ } },
EOF
    return 0
  fi
  cat <<EOF
    { "name": "carrier-in", "type": "RawSocket",
      "settings": { "capture-filter-mode": "source-ip", "capture-ip": "${sdst:-$peer}",
                    $(cap_filter "$proto"), "multi-queue": $MQ },
      "next": "carrier-swap" },
    { "name": "carrier-swap", "type": "IpManipulator",
      "settings": { "protoswap-tcp": $proto }, "next": "carrier-addr" },
    { "name": "carrier-addr", "type": "IpOverrider",
      "settings": { "up":   { "source-ip": { "ipv4": "$NET.1" },          "dest-ip": { "ipv4": "$NET.2" } },
                    "down": { "source-ip": { "ipv4": "${ssrc:-$local_ip}" }, "dest-ip": { "ipv4": "$peer" } } },
      "next": "carrier-tun" },
    { "name": "carrier-tun", "type": "TunDevice",
      "settings": { "device-name": "$TUN", "device-ip": "$NET.2/24", "device-mtu": ${MTU:-1380} } },
EOF
}

tcp_inbound() {   # whitelist, next, [bind address]
  cat <<EOF
    { "name": "peers_inbound", "type": "TcpListener",
      "settings": { "address": "${3:-$(listen_bind "$peer")}", "port": $port, "nodelay": true,
                    "whitelist": ["$1"] },
      "next": "$2" },
EOF
}

udp_listen_head() {   # next
  cat <<EOF
    { "name": "peers_inbound", "type": "UdpListener",
      "settings": { "address": "$(listen_bind "$peer")", "port": $port,
                    "whitelist": ["$(ip_cidr "$peer")"] },
      "next": "udp_server" },
    { "name": "udp_server", "type": "$(udp_type Server)",
      "settings": { "fec": false, "kcp-send-window": 8192, "kcp-recv-window": 8192,
                    "ping-interval-ms": 10000, "no-recv-timeout-ms": 30000 },
      "next": "$1" },
EOF
}

udp_dial_tail() {
  cat <<EOF
    { "name": "udp_client", "type": "$(udp_type Client)",
      "settings": { "fec": false, "kcp-send-window": 8192, "kcp-recv-window": 8192,
                    "ping-interval-ms": 10000, "no-recv-timeout-ms": 30000 },
      "next": "udp_out" },
    { "name": "udp_out", "type": "UdpConnector",
      "settings": { "address": "$peer", "port": $port } }
EOF
}

enet_listen_head() {   # next
  cat <<EOF
    { "name": "peers_inbound", "type": "UdpListener",
      "settings": { "address": "$(listen_bind "$peer")", "port": $port,
                    "whitelist": ["$(ip_cidr "$peer")"] },
      "next": "enet_server" },
    { "name": "enet_server", "type": "EnetServer",
      "settings": {},
      "next": "$1" },
EOF
}

enet_dial_tail() {
  cat <<EOF
    { "name": "enet_client", "type": "EnetClient",
      "settings": {},
      "next": "udp_out" },
    { "name": "udp_out", "type": "UdpConnector",
      "settings": { "address": "$peer", "port": $port } }
EOF
}

gns_listen_head() {   # next
  cat <<EOF
    { "name": "peers_inbound", "type": "UdpListener",
      "settings": { "address": "$(listen_bind "$peer")", "port": $port,
                    "whitelist": ["$(ip_cidr "$peer")"] },
      "next": "gns_server" },
    { "name": "gns_server", "type": "GnsServer",
      "settings": { "send-mtu": $(core_mtu), "send-rate": 16777216 },
      "next": "$1" },
EOF
}

gns_dial_tail() {
  cat <<EOF
    { "name": "gns_client", "type": "GnsClient",
      "settings": { "send-mtu": $(core_mtu), "send-rate": 16777216 },
      "next": "udp_out" },
    { "name": "udp_out", "type": "UdpConnector",
      "settings": { "address": "$peer", "port": $port } }
EOF
}

rtmp_listen_head() {   # next
  cat <<EOF
    { "name": "peers_inbound", "type": "TcpListener",
      "settings": { "address": "$(listen_bind "$peer")", "port": $port, "nodelay": true,
                    "whitelist": ["$(ip_cidr "$peer")"] },
      "next": "rtmp_server" },
    { "name": "rtmp_server", "type": "RtmpServer",
      "settings": {},
      "next": "$1" },
EOF
}

rtmp_dial_tail() {
  cat <<EOF
    { "name": "rtmp_client", "type": "RtmpClient",
      "settings": { "tc-url": "rtmp://$(url_host "$peer"):$port/waterwall" },
      "next": "tcp_to_entry" },
    { "name": "tcp_to_entry", "type": "TcpConnector",
      "settings": { "address": "$peer", "port": $port, "nodelay": true } }
EOF
}

entry_nodes() {
  local head="" inbound="" rel="" enc="" inext=reverse_server dest=""
  if [ "$encrypt" = on ]; then
    enc=$(enc_server_json reverse_server)
    inext="enc-server"
  fi
  if [ "$reality" = on ]; then
    rel=$(reality_server_json "$inext")
    inext="reality-server"
    dest=$(cat <<EOF
    { "name": "dest-visitor", "type": "TcpConnector",
      "settings": { "address": "${cover%%:*}", "port": ${cover##*:}, "nodelay": true } }
EOF
)
  fi
  case "$kind" in
    udp)  head=$(udp_listen_head "$inext") ;;
    enet) head=$(enet_listen_head "$inext") ;;
    gns)  head=$(gns_listen_head "$inext") ;;
    rtmp) head=$(rtmp_listen_head "$inext") ;;
    tcp)  inbound=$(tcp_inbound "$(ip_cidr "$peer")" "$inext") ;;
    raw)  head=$(raw_entry); inbound=$(tcp_inbound "$NET.2/32" "$inext" "$NET.1") ;;
    ping|ping6|ping6-6in4)
      head=$(ping_entry)
      inbound=$(tcp_inbound "$NET.2/32" "$inext" "$NET.1") ;;
  esac

  cat <<EOF
{
  "name": "ww-$SLUG",
  "config-version": 1,
  "core-minimum-version": 0,
  "nodes": [
$head
$inbound
$rel
$enc
    { "name": "reverse_server", "type": "ReverseServer", "settings": {},
      "next": "bridge_reverse_side" },

    { "name": "bridge_reverse_side", "type": "Bridge", "settings": { "pair": "bridge_user_side" } },
    { "name": "bridge_user_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_side" } },

    { "name": "users_inbound", "type": "TcpListener",
      "settings": { "address": "${users_addr:-127.0.0.1}", "port": $users_port, "nodelay": true },
      "next": "bridge_user_side" }${dest:+,}
${dest:+
$dest}
  ]
}
EOF
}

exit_nodes() {
  local head="" tail="" rnext=tcp_to_entry rel="" enc=""
  case "$kind" in
    udp)
      tail=$(udp_dial_tail)
      rnext=udp_client ;;
    enet)
      tail=$(enet_dial_tail)
      rnext=enet_client ;;
    gns)
      tail=$(gns_dial_tail)
      rnext=gns_client ;;
    rtmp)
      tail=$(rtmp_dial_tail)
      rnext=rtmp_client ;;
    tcp)
      tail=$(cat <<EOF
    { "name": "tcp_to_entry", "type": "TcpConnector",
      "settings": { "address": "$peer", "port": $port, "nodelay": true } }
EOF
) ;;
    raw|ping|ping6|ping6-6in4)
      if is_ping_kind; then head=$(ping_exit); else head=$(raw_exit); fi
      tail=$(cat <<EOF
    { "name": "tcp_to_entry", "type": "TcpConnector",
      "settings": { "address": "$NET.1", "port": $port, "nodelay": true } }
EOF
) ;;
  esac
  if [ "$reality" = on ]; then
    rel=$(reality_client_json "$rnext")
    rnext="reality-client"
  fi
  if [ "$encrypt" = on ]; then
    enc=$(enc_client_json "$rnext")
    rnext="enc-client"
  fi

  cat <<EOF
{
  "name": "ww-$SLUG",
  "config-version": 1,
  "core-minimum-version": 0,
  "nodes": [
$head
    { "name": "outbound_to_local_service", "type": "TcpConnector",
      "settings": { "address": "${exit_target%%:*}", "port": ${exit_target##*:}, "nodelay": true } },

    { "name": "bridge_local_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_client_side" },
      "next": "outbound_to_local_service" },

    { "name": "bridge_reverse_client_side", "type": "Bridge", "settings": { "pair": "bridge_local_side" },
      "next": "reverse_client" },

    { "name": "reverse_client", "type": "ReverseClient", "settings": { "minimum-unused": $MIN_UNUSED },
      "next": "$rnext" },

$rel
$enc
$tail
  ]
}
EOF
}

unit_file() {
  cat <<EOF
[Unit]
Description=WaterWall tunnel (%i)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$BASE/%i
ExecStart=$BIN
Restart=always
RestartSec=3
LimitNOFILE=524288

[Install]
WantedBy=multi-user.target
EOF
}

dropin_file() {
  cat <<EOF
[Service]
$GUARD_LINE
${TUN:+ExecStartPre=-/sbin/ip link delete $TUN}
EOF
}

# Binary

# version a binary reports, empty when it prints none
bin_version() { timeout 5 "$1" -v 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true; }

ASSET=""
pick_asset() {
  case "$(uname -m)" in
    aarch64|arm64) ASSET=Waterwall-linux-gcc-arm64.zip ;;
    x86_64|amd64)
      if grep -qE '(^| )avx2( |$)' /proc/cpuinfo && grep -qE '(^| )bmi2( |$)' /proc/cpuinfo \
         && grep -qE '(^| )fma( |$)' /proc/cpuinfo; then
        ASSET=Waterwall-linux-gcc-x64.zip
      elif grep -qE '(^| )sse4_2( |$)' /proc/cpuinfo; then
        ASSET=Waterwall-linux-gcc-x64-old-cpu.zip
      else
        ASSET=""
      fi ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
}

# the pinned SHA-256 of the zip pick_asset chose; empty for an asset with none
asset_sha() {
  case "$ASSET" in
    Waterwall-linux-gcc-x64.zip)         printf '%s' "$WW_SHA_X64" ;;
    Waterwall-linux-gcc-x64-old-cpu.zip) printf '%s' "$WW_SHA_X64_OLD" ;;
    Waterwall-linux-gcc-arm64.zip)       printf '%s' "$WW_SHA_ARM64" ;;
  esac
}

# Build WaterWall on this box, after an explicit yes. Progress goes to stderr,
# because the caller captures stdout as the resulting binary path.
compile_binary() {
  local why=$1 s pkgs="" out="" d t src="/root/WaterWall-$WW_VERSION" preset=""
  local -a extra_cmake=()
  case "$(uname -m)" in
    x86_64|amd64)
      preset=linux-gcc-x64-old-cpu
      extra_cmake=(-DWW_DISABLE_ADVANCED_CPU_INSTRUCTIONS=ON -DWW_DISABLE_AVX=ON)
      ;;
    aarch64|arm64)
      preset=linux-gcc-arm64
      ;;
    *) die "unsupported architecture for source build: $(uname -m)" ;;
  esac
  say "No released WaterWall build is usable here: $why." >&2
  s=$(ask "Compile WaterWall from source now? slow on small boxes (y/N)" "n")
  case "$s" in
    y|Y|yes|YES) ;;
    *)
      {
        say ""
        say "Build it on any box, copy the binary here, then re-run with --bin:"
        say "  apt-get install -y build-essential g++ cmake ninja-build git"
        say "  git clone --depth 1 --branch $WW_VERSION https://github.com/radkesvat/WaterWall.git && cd WaterWall"
        say "  cmake --preset $preset ${extra_cmake[*]}${extra_cmake[*]:+ }-DWW_PACK_RUNTIME=OFF -DWW_ENABLE_IPO=OFF -DCMAKE_C_COMPILER_LAUNCHER= -DCMAKE_CXX_COMPILER_LAUNCHER= \"-DCMAKE_C_FLAGS=-Wno-error=maybe-uninitialized -Wno-error=array-bounds -Wno-error=stringop-overflow -Wno-error=stringop-overread\""
        say "  cmake --build --preset $preset --parallel 1"
        say "  -> build/$preset/Release/Waterwall"
      } >&2
      die "no binary to install"
      ;;
  esac

  # Disable gcc 13 -Werror false positives and ccache, and strip -march on pre-SSE4.2 CPUs.
  # Only reuse an existing build whose git tag matches $WW_VERSION (master shares the version string).
  local b
  for b in /root/*/build*/"$preset"/Release/Waterwall; do
    [ -x "$b" ] || continue
    d=${b%%/build*}
    if [ "$(git -C "$d" describe --tags --always 2>/dev/null)" = "$WW_VERSION" ]; then
      say "using the $WW_VERSION build at $b" >&2
      out=$b
      break
    fi
  done

  if [ ! -x "$out" ]; then
    out=$src/build/$preset/Release/Waterwall
    # Install only missing tools; requesting an already-present build-essential can fail on stale apt indexes.
    for t in gcc g++ cmake ninja git; do
      command -v "$t" >/dev/null 2>&1 && continue
      case "$t" in
        gcc)   pkgs="$pkgs build-essential" ;;
        ninja) pkgs="$pkgs ninja-build" ;;
        *)     pkgs="$pkgs $t" ;;
      esac
    done
    if [ -n "$pkgs" ]; then
      command -v apt-get >/dev/null 2>&1 \
        || die "install these by hand first:$pkgs"
      say "installing build dependencies:$pkgs ..." >&2
      apt-get update -qq >&2 || true
      # shellcheck disable=SC2086  # a list of package names
      DEBIAN_FRONTEND=noninteractive apt-get install -y $pkgs >&2 \
        || die "could not install the build dependencies:$pkgs"
    fi
    if [ -d "$src" ] && [ "$(git -C "$src" describe --tags --always 2>/dev/null)" != "$WW_VERSION" ]; then
      rm -rf "$src"
    fi
    if [ ! -d "$src/.git" ]; then
      say "cloning WaterWall $WW_VERSION ..." >&2
      git clone --depth 1 --branch "$WW_VERSION" \
        https://github.com/radkesvat/WaterWall.git "$src" >&2 \
        || die "could not clone WaterWall $WW_VERSION into $src"
    fi
    # Clamp nested waterwall_host_protoc build to 1 job so small boxes do not OOM.
    if [ -f "$src/ww/cmake/dependencies/build_host_protoc.cmake" ]; then
      sed -i 's/--target waterwall_host_protoc --parallel 4 /--target waterwall_host_protoc --parallel 1 /' \
        "$src/ww/cmake/dependencies/build_host_protoc.cmake"
    fi
    say "configuring ..." >&2
    ( cd "$src" && cmake --preset "$preset" \
        "${extra_cmake[@]}" \
        -DWW_PACK_RUNTIME=OFF -DWW_ENABLE_IPO=OFF -DCMAKE_C_COMPILER_LAUNCHER= -DCMAKE_CXX_COMPILER_LAUNCHER= "-DCMAKE_C_FLAGS=-Wno-error=maybe-uninitialized -Wno-error=array-bounds -Wno-error=stringop-overflow -Wno-error=stringop-overread" ) >&2 || die "cmake configure failed"
    say "building - this is the long part ..." >&2
    ( cd "$src" && cmake --build --preset "$preset" --parallel 1 ) >&2 \
      || die "build failed"
    [ -x "$out" ] || die "the build reported success but $out is missing"
  fi

  local ver rc=0
  ver=$(timeout 5 "$out" -v 2>/dev/null) || rc=$?
  ver=${ver%%$'\n'*}
  case "$rc" in
    0)   if [ -n "$ver" ]; then say "${C_GR}compiled OK${C_RST}: $ver -> $out" >&2
         else say "${C_GR}compiled OK${C_RST} -> $out" >&2; fi ;;
    124) say "${C_GR}compiled OK${C_RST} -> $out (no version output)" >&2 ;;
    *)   die "the build finished but $out does not run here (exit $rc)" ;;
  esac
  say "$out"
}

extract_zip() {   # zip-path dest-dir
  if command -v unzip >/dev/null 2>&1; then
    unzip -oq "$1" -d "$2" >&2
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys,zipfile;zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$1" "$2" >&2
  else
    return 127
  fi
}

fetch_binary() {   # -> path of an extracted Waterwall, inside $BASE/.staging
  local url got choice p dl_ok expect z_got z_expect rc=0
  local -a proto_args
  command -v curl >/dev/null 2>&1 || die "curl is required to download WaterWall (install curl, or pass --bin PATH)"
  pick_asset
  if [ -z "$ASSET" ]; then
    compile_binary "this CPU has neither AVX2/BMI2/FMA nor SSE4.2"
    return
  fi
  while :; do
    # recomputed every pass: a failed GitHub fetch switches WW_MIRROR and retries
    url="https://github.com/radkesvat/WaterWall/releases/download/$WW_VERSION/$ASSET"
    if [ -n "$WW_MIRROR" ]; then
      url="$WW_MIRROR"
    fi
    # --proto '=https' would refuse a plain-http mirror, and the local mirror is http
    proto_args=(--proto '=https' --proto-redir '=https')
    case "$url" in https:*) ;; *) proto_args=(--proto '=http,https' --proto-redir '=http,https') ;; esac
    rm -rf "$BASE/.staging"; mkdir -p "$BASE/.staging"
    say "downloading $ASSET ($WW_VERSION) ..." >&2
    dl_ok=0
    if curl -fsSL "${proto_args[@]}" --tlsv1.2 --connect-timeout 20 \
         --max-time 600 --retry 2 --retry-delay 3 --retry-all-errors \
         -o "$BASE/.staging/ww.zip" "$url"; then
      dl_ok=1
    fi

    if [ "$dl_ok" -eq 1 ]; then
      got=$(sha256sum "$BASE/.staging/ww.zip" | cut -d' ' -f1)
      say "sha256 of $ASSET: $got" >&2
      # the mirror and a typed URL are plain HTTP, so the bytes are only trusted
      # once they match the pinned release hash (or an explicit --sha256)
      expect=${want_sha,,}
      [ -n "$expect" ] || expect=$(asset_sha)
      if [ -z "$expect" ]; then
        rm -rf "$BASE/.staging"
        die "no pinned checksum for $ASSET; pass --sha256 HEX"
      elif [ "$got" != "$expect" ]; then
        rm -rf "$BASE/.staging"
        die "$ASSET from $url does not match the expected sha256 $expect: a damaged, altered or different release; nothing installed"
      else
        say "    checksum matches $WW_VERSION" >&2
      fi
      rc=0
      extract_zip "$BASE/.staging/ww.zip" "$BASE/.staging" || rc=$?
      if [ "$rc" -eq 127 ]; then die "need unzip or python3 to open $ASSET"
      elif [ "$rc" -ne 0 ]; then die "cannot extract $ASSET"; fi
      [ -f "$BASE/.staging/Waterwall" ] || die "$ASSET did not contain a Waterwall binary"
      say "$BASE/.staging/Waterwall"
      return
    fi

    if [ "$dl_ok" -eq 0 ] && [ -z "$WW_MIRROR" ] && [ -n "$WW_MIRROR_BASE" ]; then
      say "    github unreachable, trying $WW_MIRROR_BASE/${ASSET%.zip}-$WW_VERSION.zip" >&2
      WW_MIRROR="$WW_MIRROR_BASE/${ASSET%.zip}-$WW_VERSION.zip"
      continue
    fi
    if [ -t 0 ] && [ -t 2 ]; then
      say "" >&2
      say "${C_YE}GitHub download failed.${C_RST}" >&2
      say "Options:" >&2
      say "  1) Enter custom download URL / mirror" >&2
      say "  2) Specify path to local Waterwall binary or ww.zip" >&2
      say "  3) Attempt to compile from source" >&2
      say "  0) Abort" >&2
      choice=$(ask "Choose option" "1")
      case "$choice" in
        1)
          # url is recomputed at the top of the loop, so a custom URL has to land
          # in WW_MIRROR or it is discarded on the next pass
          WW_MIRROR=$(ask "Download URL" "${WW_MIRROR:-$url}")
          continue
          ;;
        2)
          p=$(ask "Path to file" "/root/Waterwall")
          if [ -f "$p" ]; then
            rm -rf "$BASE/.staging"; mkdir -p "$BASE/.staging"
            case "$p" in
              *.zip)
                z_got=$(sha256sum "$p" | cut -d' ' -f1)
                z_expect=${want_sha,,}
                [ -n "$z_expect" ] || z_expect=$(asset_sha)
                if [ -z "$z_expect" ] || [ "$z_got" != "$z_expect" ]; then
                  case "$(ask "$p sha256 ($z_got) does not match $WW_VERSION (${z_expect:-none}), extract anyway? (y/N)" "n")" in
                    y|Y|yes|YES) ;;
                    *) continue ;;
                  esac
                fi
                extract_zip "$p" "$BASE/.staging" || true
                p="$BASE/.staging/Waterwall"
                ;;
            esac
            if [ -f "$p" ]; then
              chmod 755 "$p" 2>/dev/null || true
              if [ -x "$p" ]; then
                # an explicit choice, but a different release still needs saying out loud
                if ! pinned_bin_ok "$p"; then
                  case "$(ask "$p does not report $WW_VERSION; use it anyway? (y/N)" "n")" in
                    y|Y|yes|YES) ;;
                    *) continue ;;
                  esac
                fi
                say "$p"
                return
              fi
            fi
          fi
          say "File not found or not usable: $p" >&2
          continue
          ;;
        3)
          compile_binary "the download from GitHub failed"
          return
          ;;
        *)
          die "download failed; aborted"
          ;;
      esac
    else
      die "download from GitHub and mirror failed (non-interactive; pass --bin PATH)"
    fi
  done
}

bin_recorded_current() {   # a tunnel here recorded this exact binary as the pinned version
  local cur d
  cur=$(sha256sum "$BIN" 2>/dev/null | cut -d' ' -f1) || return 1
  [ -n "$cur" ] || return 1
  for d in "$BASE"/*/; do
    [ -f "$d/install.conf" ] || continue
    if grep -qx "ww_version=$WW_VERSION" "$d/install.conf" && grep -qx "bin_sha=$cur" "$d/install.conf"; then
      return 0
    fi
  done
  return 1
}

# 0 when $1 runs here and reports exactly the pinned version
pinned_bin_ok() {
  local v
  [ -f "$1" ] && [ -x "$1" ] || return 1
  v=$(bin_version "$1")
  [ "$v" = "${WW_VERSION#v}" ]
}

# Reuses the installed binary when it is already the pinned version, so a re-run
# needs no GitHub access at all.
resolve_binary() {
  local have out rc=0
  if [ -n "$bin" ]; then
    [ -f "$bin" ] || die "--bin: no such file: $bin"
    [ -x "$bin" ] || die "--bin: not executable: $bin"
    timeout 5 "$bin" -v >/dev/null 2>&1 || rc=$?
    case "$rc" in 0|124) ;; *) die "--bin: $bin does not run here (exit $rc)" ;; esac
    say "$bin"
    return
  fi
  if [ -x "$BIN" ]; then
    out=$(timeout 5 "$BIN" -v 2>/dev/null) || rc=$?
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ]; then
      have=$(printf '%s\n' "$out" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
      # no version printed: only a binary this installer recorded as the pinned one counts
      if [ "$have" = "${WW_VERSION#v}" ] || { [ -z "$have" ] && bin_recorded_current; }; then
        say "$BIN"
        return
      fi
    fi
  fi
  # Offline fallback in /root only (never /tmp or cwd since this runs as root), matching $WW_VERSION.
  if [ "$BASE" = /etc/waterwall ]; then
    if [ -f /root/Waterwall ] && [ -x /root/Waterwall ]; then
      if pinned_bin_ok /root/Waterwall; then
        say "    found local binary: /root/Waterwall ($WW_VERSION)" >&2
        say /root/Waterwall
        return
      fi
      say "    /root/Waterwall is not $WW_VERSION; not using it" >&2
    fi
    if [ -f /root/ww.zip ]; then
      local z_got z_expect
      z_expect=${want_sha,,}
      if [ -z "$z_expect" ]; then
        pick_asset
        z_expect=$(asset_sha)
      fi
      z_got=$(sha256sum /root/ww.zip 2>/dev/null | cut -d' ' -f1) || z_got=""
      if [ -n "$z_expect" ] && [ "$z_got" = "$z_expect" ]; then
        rm -rf "$BASE/.staging"; mkdir -p "$BASE/.staging"
        extract_zip /root/ww.zip "$BASE/.staging" || true
        if [ -f "$BASE/.staging/Waterwall" ]; then chmod 755 "$BASE/.staging/Waterwall"; fi
        if pinned_bin_ok "$BASE/.staging/Waterwall"; then
          say "    found local archive: /root/ww.zip ($WW_VERSION)" >&2
          say "$BASE/.staging/Waterwall"
          return
        fi
        say "    /root/ww.zip does not hold $WW_VERSION; not using it" >&2
        rm -rf "$BASE/.staging"
      else
        say "    /root/ww.zip does not match expected sha256 for $WW_VERSION; ignoring it" >&2
      fi
    fi
  fi
  fetch_binary
}

# Reality cover check
# Reality TlsClient verifies cert chain and SNI through the entry box; only entry can reach and check the cover.

# HOST:PORT SNI. Prints one line per finding. Returns 0 (warnings allowed), 1 when
# something would stop the tunnel, 2 when it could not be checked.
cover_check() {
  local hp=$1 name=$2 out lvl msg rc=0 bad=0
  COVER_WARN=0
  if ! command -v python3 >/dev/null 2>&1; then say "    cover   : not checked (python3 is needed for the TLS test)"; return 2; fi
  out=$(timeout 40 python3 - "${hp%%:*}" "${hp##*:}" "$name" <<'PY'
import socket, ssl, sys, time

host, port, sni = sys.argv[1], int(sys.argv[2]), sys.argv[3]

def emit(level, msg):
    print("%s\t%s" % (level, msg), flush=True)

def dial():
    s = socket.create_connection((host, port), timeout=6)
    s.settimeout(8)
    return s

def context(verify):
    c = ssl.create_default_context()
    if not verify:
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    c.set_alpn_protocols(["h2", "http/1.1"])   # what WaterWall's TlsClient offers by default
    return c

t0 = time.time()
try:
    raw = dial()
except OSError as e:
    emit("fail", "cannot connect to %s:%d (%s): the Reality handshake runs through this cover, so the tunnel would not connect" % (host, port, e.strerror or e))
    sys.exit(1)
emit("ok", "tcp: %s:%d answered in %d ms" % (host, port, (time.time() - t0) * 1000))

verr = None
try:
    tls = context(True).wrap_socket(raw, server_hostname=sni)
except ssl.SSLCertVerificationError as e:
    verr = e
except (ssl.SSLError, OSError) as e:
    emit("fail", "tls: the handshake with SNI %s failed (%s): not a TLS site, or one that refuses this name" % (sni, getattr(e, "reason", None) or e))
    sys.exit(1)

CHAIN = (18, 19, 20, 21)   # the issuer is not a root THIS box knows

def refused(e):
    emit("fail", "cert: %s. The tunnel's TLS handshake verifies this and would be refused" % (getattr(e, "verify_message", None) or e))
    sys.exit(1)

if verr is not None:
    why = getattr(verr, "verify_message", None) or str(verr)
    if getattr(verr, "verify_code", 0) not in CHAIN:
        refused(verr)
    try:
        tls = context(False).wrap_socket(dial(), server_hostname=sni)   # look at the rest unverified
    except (ssl.SSLError, OSError) as e:
        emit("fail", "tls: the handshake with SNI %s failed (%s)" % (sni, getattr(e, "reason", None) or e))
        sys.exit(1)
    # WaterWall uses a built-in CA bundle, so verify name and dates even when the host lacks the issuer.
    note = "cert: %s. This box's CA store may lack the issuer while WaterWall's built-in bundle has it; confirm by checking the tunnel connects" % why
    flag = getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    if flag:
        try:
            c = ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True)))
            c.verify_flags |= flag
            c.verify_flags &= ~ssl.VERIFY_X509_STRICT
            c.wrap_socket(dial(), server_hostname=sni)
            note = "cert: the issuer is not in this box's CA store, but the name %s and the dates are fine; WaterWall checks against its own built-in bundle" % sni
        except ssl.SSLCertVerificationError as e2:
            if getattr(e2, "verify_code", 0) not in CHAIN:
                refused(e2)
        except (ssl.SSLError, OSError):
            pass
    emit("warn", note)
else:
    cert = tls.getpeercert()
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
    names = ", ".join(v for k, v in cert.get("subjectAltName", ()) if k == "DNS") or sni
    if days < 14:
        emit("warn", "cert: valid for %s but expires in %d days" % (names, days))
    else:
        emit("ok", "cert: valid for %s, %d days left" % (names, days))

ver, cipher, alpn = tls.version(), tls.cipher()[0], tls.selected_alpn_protocol() or "none"
if ver == "TLSv1.3":
    emit("ok", "tls: TLSv1.3 (%s), alpn %s, handshake %d ms" % (cipher, alpn, (time.time() - t0) * 1000))
else:
    emit("warn", "tls: %s (%s). It works, but the TLS 1.3 camouflage path is not used; a cover that negotiates TLS 1.3 is preferred" % (ver, cipher))
PY
) || rc=$?
  if [ -z "$out" ]; then
    say "    cover   : not checked (the test produced no result, exit $rc)"
    return 2
  fi
  while IFS=$'\t' read -r lvl msg; do
    case "$lvl" in
      ok)   say "    ${C_GR}ok${C_RST}      $msg" ;;
      warn) say "    ${C_YE}warning${C_RST} $msg"; COVER_WARN=1 ;;
      fail) say "    ${C_RE}problem${C_RST} $msg"; bad=1 ;;
    esac
  done <<<"$out"
  [ "$bad" = 0 ]
}

# Patch cover HOST:PORT and SNI on tunnel $1, back up .bak-pre-cover, and roll back if restart fails.
apply_cover() {   # slug cover sni
  local s=$1 new_cov=$2 new_sni=$3 d conf f was jr=0 chost cport changed=""
  d="$BASE/$s"; conf="$d/install.conf"; f="$d/nodes.json"
  [ -f "$conf" ] && [ -f "$f" ] || die "no tunnel named $s here"
  chost=${new_cov%%:*}; cport=${new_cov##*:}
  was=$(systemctl is-active "waterwall@$s" 2>/dev/null) || was=""
  cp -p "$f" "$f.bak-pre-cover"
  cp -p "$conf" "$conf.bak-pre-cover"
  if command -v python3 >/dev/null 2>&1; then
    changed=$(python3 - "$f" "$chost" "$cport" "$new_sni" <<'PYCOV'
import json, sys
path, chost, cport, new_sni = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(path, encoding="utf-8") as fh:
    doc = json.load(fh)
nodes = doc.get("nodes") or []
by_name = {n.get("name"): n for n in nodes if isinstance(n, dict) and n.get("name")}
dest_name = ""
for n in nodes:
    if isinstance(n, dict) and n.get("type") == "RealityServer":
        dest_name = (n.get("settings") or {}).get("destination") or "dest-visitor"
        break
if not dest_name and "dest-visitor" in by_name:
    dest_name = "dest-visitor"
mode = ""
if dest_name and dest_name in by_name and chost and cport:
    st = by_name[dest_name].setdefault("settings", {})
    st["address"] = chost
    st["port"] = int(cport)
    mode = "cover"
else:
    for n in nodes:
        if isinstance(n, dict) and n.get("type") == "RealityClient":
            n.setdefault("settings", {})["sni"] = new_sni
            mode = "sni"
            break
if not mode:
    sys.exit(2)
with open(path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
print(mode)
PYCOV
    ) || jr=$?
    changed=${changed//$'\r'/}
    if [ "$jr" != 0 ]; then
      cp -f "$f.bak-pre-cover" "$f"
      [ "$jr" = 2 ] && die "$s: no Reality cover/client node found in nodes.json"
      die "$s: failed to patch $(basename "$f"); restored previous config"
    fi
  else
    if grep -q '"name": *"dest-visitor"' "$f"; then
      sed -i -E "/\"name\": *\"dest-visitor\"/,/\"port\": *[0-9]+/ { s/(\"address\": *\")[^\"]*(\")/\1$chost\2/; s/(\"port\": *)[0-9]+/\1$cport/; }" "$f"
      changed=cover
    elif grep -q '"RealityClient"' "$f"; then
      sed -i -E "/\"type\": *\"RealityClient\"/,/\"verify\":/ s/(\"sni\": *\")[^\"]*(\")/\1$new_sni\2/" "$f"
      changed=sni
    else
      cp -f "$f.bak-pre-cover" "$f"
      die "$s: no Reality cover/client node found in nodes.json"
    fi
  fi
  json_ok "$f" && jr=0 || jr=$?
  if [ "$jr" = 1 ]; then
    cp -f "$f.bak-pre-cover" "$f"
    die "$s: the patch left invalid JSON; restored $(basename "$f")"
  fi
  if grep -q '^sni=' "$conf"; then sed -i "s|^sni=.*|sni=$new_sni|" "$conf"; else printf 'sni=%s\n' "$new_sni" >> "$conf"; fi
  if [ "$changed" = cover ] && [ -n "$new_cov" ]; then
    if grep -q '^cover=' "$conf"; then sed -i "s|^cover=.*|cover=$new_cov|" "$conf"; else printf 'cover=%s\n' "$new_cov" >> "$conf"; fi
  fi
  sni=$new_sni; [ -z "$new_cov" ] || cover=$new_cov
  if [ "$was" != active ]; then
    say "$s: cover updated to $new_sni${new_cov:+ ($new_cov)}; it applies when the tunnel starts"
  elif systemctl restart "waterwall@$s" && unit_stable "waterwall@$s"; then
    say "$s: ${C_GR}cover updated to $new_sni${new_cov:+ ($new_cov)}, restarted${C_RST}"
  else
    cp -f "$f.bak-pre-cover" "$f"
    cp -f "$conf.bak-pre-cover" "$conf"
    restart_restored "waterwall@$s"
    die "$s did not come back with the new cover; restored previous config"
  fi
  say "${C_YE}other end${C_RST}: set SNI $new_sni on the other box too (Tunnel Management -> 3)"
}

# Prompts for a new SNI domain (and resolves/checks cover HOST:PORT on entry).
# Sets NEW_SNI and NEW_COV; returns 1 when the operator cancels.
prompt_new_cover() {   # role cur_sni cur_cov
  local r=$1 cur_sni=${2:-${WW_SNI:-}} cur_cov=${3:-} rip chost cport c a
  cport=${cur_cov##*:}; case "$cport" in ''|0*|*[!0-9]*) cport=443 ;; esac
  while :; do
    NEW_SNI=$(ask "New SNI domain" "$cur_sni")
    case "$NEW_SNI" in ''|-*|*[!A-Za-z0-9.-]*) say "SNI must be a hostname: $NEW_SNI"; continue ;; esac
    if [ "$r" = entry ]; then
      rip=$(lookup_ipv4 "$NEW_SNI" || true)
      NEW_COV=$(ask "Cover HOST:PORT" "${rip:-$NEW_SNI}:$cport")
      if ! valid_hostport "$NEW_COV"; then say "cover must be HOST:PORT: $NEW_COV"; continue; fi
      chost=${NEW_COV%%:*}; cport=${NEW_COV##*:}
      if ! is_ipv4 "$chost"; then
        rip=$(lookup_ipv4 "$chost" || true)
        if [ -z "$rip" ]; then
          say "${C_YE}could not resolve $chost to an IPv4 address${C_RST}"
          continue
        fi
        say "resolved $chost -> $rip"
        chost=$rip
      fi
      NEW_COV="$chost:$cport"
      say "checking $NEW_COV (SNI $NEW_SNI) ..."
      c=0; cover_check "$NEW_COV" "$NEW_SNI" || c=$?
      if [ "$c" = 1 ] || [ "${COVER_WARN:-0}" = 1 ]; then
        a=$(ask "This cover also looks unsuitable. 1) try another domain  2) apply anyway  3) cancel" "1")
        case "$a" in
          1) cur_sni=$NEW_SNI; continue ;;
          2) return 0 ;;
          *) say "nothing changed."; return 1 ;;
        esac
      fi
      return 0
    else
      NEW_COV=""
      return 0
    fi
  done
}

# Interactive prompt loop to pick, resolve, verify and apply a new cover for tunnel $1.
change_tunnel_cover() {   # slug
  local s=$1 r cur_sni cur_cov
  r=$(conf_get "$BASE/$s/install.conf" role)
  cur_sni=$(conf_get "$BASE/$s/install.conf" sni)
  cur_cov=$(conf_get "$BASE/$s/install.conf" cover)
  prompt_new_cover "$r" "$cur_sni" "$cur_cov" || return 1
  apply_cover "$s" "$NEW_COV" "$NEW_SNI"
}

# Install flow, entry side with Reality only. $1 = 1 when the run was named on the command
# line (a pasted pairing command), which only warns: it must not stop to ask.
cover_gate() {
  local named=$1 rc=0 a
  [ "$role" = entry ] && [ "$reality" = on ] && [ "$dry" != 1 ] && [ "$bench" != 1 ] || return 0
  while :; do
    rc=0
    say ""
    say "checking the Reality cover $cover (SNI $sni) from this box ..."
    cover_check "$cover" "$sni" || rc=$?
    if [ "$rc" != 1 ] && [ "${COVER_WARN:-0}" != 1 ]; then return 0; fi
    if [ "$named" = 0 ] && [ -t 0 ] && [ -t 1 ]; then
      a=$(ask "This cover looks unsuitable. Change the cover domain now? (Y/n)" "y")
      case "$a" in
        n|N|no|NO)
          if [ "$rc" = 1 ]; then
            a=$(ask "The cover has a problem (above). Install anyway? (y/N)" "n")
            case "$a" in y|Y|yes|YES) return 0 ;; *) die "stopped: choose another --cover / --sni (--check-cover tests one without installing)" ;; esac
          fi
          return 0
          ;;
        *)
          if prompt_new_cover entry "$sni" "$cover"; then
            sni=$NEW_SNI
            cover=$NEW_COV
            return 0
          fi
          ;;
      esac
    else
      [ "$rc" != 1 ] || say "${C_YE}continuing anyway${C_RST}: fix the cover (--cover / --sni) or the tunnel may not connect"
      return 0
    fi
  done
}

# Print "HOST:PORT SNI" for an entry Reality tunnel; returns 1 if none, 2 if unrecorded in install.conf.
cover_of() {
  local f="$BASE/$1/install.conf" r y c n
  r=$(conf_get "$f" role); y=$(conf_get "$f" reality)
  [ "$r" = entry ] && [ "$y" = on ] || return 1
  c=$(conf_get "$f" cover); n=$(conf_get "$f" sni)
  [ -n "$c" ] && [ -n "$n" ] || return 2
  printf '%s %s' "$c" "$n"
}

# Check cover on named tunnels ($1=1 skips non-Reality tunnels); returns 0 ok, 1 problem, 3 nothing to check.
cover_check_tunnels() {
  local quiet=$1 t cs r c rc=0 found=0 a
  shift
  for t in "$@"; do
    [ -f "$BASE/$t/install.conf" ] || die "no tunnel named $t here (have: $(tunnels_list | tr '\n' ' '))"
    r=0; cs=$(cover_of "$t") || r=$?
    case "$r" in
      1) [ "$quiet" = 1 ] || say "$t is not an entry-side Reality tunnel: there is no cover to check from here"; continue ;;
      2) say "tunnel $t: no cover or SNI recorded in install.conf; test it with --cover HOST:PORT --sni NAME"; found=1; continue ;;
    esac
    found=1
    say "tunnel $t: cover ${cs% *}  SNI ${cs#* }"
    c=0; cover_check "${cs% *}" "${cs#* }" || c=$?
    # Cover check needs no root or lock; changing a bad cover checks root and takes the lock first.
    if [ "$do_cover" = 1 ] && [ -t 0 ] && [ -t 1 ] && { [ "$c" = 1 ] || [ "${COVER_WARN:-0}" = 1 ]; }; then
      if [ "$(id -u)" != 0 ]; then
        say "    run this as root to change the cover of $t"
      else
        a=$(ask "Cover for $t is unsuitable. Change it now? (Y/n)" "y")
        case "$a" in n|N|no|NO) ;; *) take_lock; change_tunnel_cover "$t" && c=0 || true ;; esac
      fi
    fi
    [ "$c" != 1 ] || rc=1
  done
  [ "$found" = 1 ] || return 3
  return "$rc"
}

# --check-cover [--name TUNNEL | --cover HOST:PORT --sni NAME]: read-only unless interactive on a tunnel
cover_check_cmd() {
  local rc=0 names q=1
  if [ -n "$cover" ] || [ -n "$sni" ]; then
    [ -n "$sni" ] || sni=${WW_SNI:-}
    [ -n "$sni" ] || die "--check-cover needs --sni NAME"
    [ -n "$cover" ] || cover=${WW_COVER:-}
    [ -n "$cover" ] || cover="$(resolve_domain_ip "$sni"):443"
    check_hostport "$cover" "cover"
    case "$sni" in ''|-*|*[!A-Za-z0-9.-]*) die "SNI must be a hostname: $sni" ;; esac
    say "cover $cover  SNI $sni"
    cover_check "$cover" "$sni" || rc=$?
    return "$rc"
  fi
  if [ -n "$slug" ]; then names=$slug; q=0; else names=$(tunnels_list); fi
  # shellcheck disable=SC2086
  cover_check_tunnels "$q" $names || rc=$?
  if [ "$rc" = 3 ]; then
    [ -n "$slug" ] || say "no Reality tunnel on this box; test one with --cover HOST:PORT --sni NAME"
    return 0
  fi
  return "$rc"
}

# Entry Reality does not store SNI; prompt for it on adoption and save ASKED_SNI without blocking.
adopt_cover_check() {   # HOST:PORT [SNI]
  local c=$1 n=${2:-}
  ASKED_SNI=""
  if [ -z "$n" ]; then
    n=${WW_SNI:-}
    if [ -t 0 ]; then n=$(ask "SNI the other end uses for this cover (this side does not store it)" "$n"); fi
    case "$n" in ''|-*|*[!A-Za-z0-9.-]*) say "    cover   : not checked (the SNI is not a hostname: $n)"; return 0 ;; esac
    ASKED_SNI=$n
  fi
  say "    checking the cover $c (SNI $n) ..."
  cover_check "$c" "$n" || true
}

menu_cover_check() {
  local picked="" rc=0 a rip=""
  reset_state
  if [ -n "$(tunnels_list)" ] && pick_tunnel; then
    if [ "$role" != entry ]; then
      say "the cover is dialed from the entry box; run this check there"
      return 0
    fi
    if [ "$reality" != on ]; then
      say "$SLUG does not use Reality; enter a cover to test by hand"
      cover=""; sni=""
    else
      picked=$SLUG
    fi
  fi
  if [ -z "$cover" ] || [ -z "$sni" ]; then
    sni=$(ask "SNI name" "${WW_SNI:-}")
    case "$sni" in ''|-*|*[!A-Za-z0-9.-]*) die "SNI must be a hostname: $sni" ;; esac
    rip=$(lookup_ipv4 "$sni" || true)
    cover=$(ask "Cover HOST:PORT" "${rip:-$sni}:443")
  fi
  check_hostport "$cover" "cover"
  say ""
  say "cover $cover  SNI $sni"
  cover_check "$cover" "$sni" || rc=$?
  if [ -n "$picked" ] && { [ "$rc" = 1 ] || [ "${COVER_WARN:-0}" = 1 ]; }; then
    say ""
    a=$(ask "Cover $cover (SNI $sni) is unsuitable. Change the cover for $picked now? (Y/n)" "y")
    case "$a" in n|N|no|NO) say "nothing changed." ;; *) change_tunnel_cover "$picked" || true ;; esac
  fi
}

check_raw_prereqs() {
  [ -c /dev/net/tun ] || modprobe tun 2>/dev/null || true
  [ -c /dev/net/tun ] || die "/dev/net/tun is missing and the tun module will not load"
  command -v ip >/dev/null 2>&1 || die "iproute2 (ip) is required for the tun device"
  command -v iptables >/dev/null 2>&1 \
    || die "iptables is required: the raw carrier installs its own NFQUEUE rules"
  if ver_ge "$(cfg_version)" 1.6.0; then
    command -v iptables-save >/dev/null 2>&1 \
      || die "iptables-save is required for RawSocket mark selection in WaterWall 1.6+"
  fi
}

preflight() {
  if is_tun_kind; then
    check_raw_prereqs
  fi
  # a taken port is skipped silently by WaterWall; catch it here instead
  if [ "$role" = entry ]; then
    local p ports
    # a raw or ping tunnel's carrier port lives on the tun address, not on the public IP
    if is_tun_kind; then ports=$users_port; else ports="$port $users_port"; fi
    for p in $ports; do
      if ! systemctl is-active --quiet "$UNIT" 2>/dev/null && port_busy "$p"; then
        die "port $p is already in use on this box"
      fi
    done
  fi
}

# Install

BACKUP=""   # the copy the last backup() made; empty when there was nothing to copy
backup() { BACKUP=""; if [ -f "$1" ]; then BACKUP="$1.bak-$(stamp)"; cp -f "$1" "$BACKUP"; fi; }

write_state() {
  local def_mtu
  def_mtu=$(default_mtu)
  {
    printf 'slug=%s\n' "$SLUG"
    printf 'index=%s\n' "$INDEX"
    printf 'tun=%s\n' "$TUN"
    printf 'net=%s\n' "$NET"
    printf 'role=%s\n' "$role"
    printf 'peer=%s\n' "$peer"
    printf 'port=%s\n' "$port"
    printf 'carrier=%s\n' "$kind"
    printf 'proto=%s\n' "$proto"
    printf 'ssrc=%s\n' "$ssrc"
    printf 'sdst=%s\n' "$sdst"
    printf 'pass=%s\n' "$pass"
    printf 'local_ip=%s\n' "$local_ip"
    printf 'users_port=%s\n' "$users_port"
    [ -z "$users_addr" ] || [ "$users_addr" = "127.0.0.1" ] || printf 'users_addr=%s\n' "$users_addr"
    printf 'exit_target=%s\n' "$exit_target"
    printf 'cover=%s\n' "$cover"
    printf 'sni=%s\n' "$sni"
    printf 'reality=%s\n' "$reality"
    printf 'encrypt=%s\n' "$encrypt"
    [ "${pkt_encrypt:-off}" != on ] || printf 'pkt_encrypt=on\n'
    [ -z "$opaque" ] || printf 'opaque=%s\n' "$opaque"
    printf 'workers=%s\n' "$workers"
    [ "${MTU:-$def_mtu}" = "$def_mtu" ] || printf 'mtu=%s\n' "$MTU"
    printf 'ww_version=%s\n' "${installed_ww_version:-$WW_VERSION}"
    printf 'bin_sha=%s\n' "$bin_sha"
  } > "$DIR/install.conf"
}

# Duplicate-instance guard
# Refuse starting a raw/ping unit whose tun device or /24 is already held by another active tunnel (fail-open on guard errors).
GUARD_LINE="ExecStartPre=/bin/sh -c 'test -x /usr/local/bin/ww-guard || exit 0; exec /usr/local/bin/ww-guard %i'"

install_guard() {
  cat > /usr/local/bin/ww-guard <<'GUARDEOF'
#!/usr/bin/env bash
slug="${1:-}"
[ -n "$slug" ] || exit 0
base=${WW_BASE:-/etc/waterwall}
rd() { sed -n "s/^$2=//p;T;q" "$base/$1/install.conf" 2>/dev/null || true; }
case "$(rd "$slug" carrier)" in raw|ping|ping6|ping6-6in4) ;; *) exit 0 ;; esac
mytun=$(rd "$slug" tun); mynet=$(rd "$slug" net)
for u in $(systemctl list-units 'waterwall@*.service' --state=active,activating --plain --no-legend 2>/dev/null | awk '{print $1}'); do
  o=${u#waterwall@}; o=${o%.service}
  [ "$o" = "$slug" ] && continue
  case "$(rd "$o" carrier)" in raw|ping|ping6|ping6-6in4) ;; *) continue ;; esac
  if { [ -n "$mytun" ] && [ "$(rd "$o" tun)" = "$mytun" ]; } || { [ -n "$mynet" ] && [ "$(rd "$o" net)" = "$mynet" ]; }; then
    echo "ww-guard: $slug shares tun $mytun / net $mynet.0/24 with the running tunnel $o; not starting it" >&2
    systemctl --no-block stop "waterwall@$slug" >/dev/null 2>&1
    exit 1
  fi
done
exit 0
GUARDEOF
  chmod 755 /usr/local/bin/ww-guard
}

# tunnel.conf of an existing tunnel gains the guard line ahead of the tun delete;
# anything not in the generated shape is left alone
refresh_dropin() {   # slug
  local f="$UNITDIR/waterwall@$1.service.d/tun.conf"
  [ -f "$f" ] || return 1
  grep -q 'ww-guard' "$f" && return 1
  grep -q '^ExecStartPre=-/sbin/ip link delete' "$f" || return 1
  { sed -n '/^ExecStartPre=-\/sbin\/ip link delete/q;p' "$f"; printf '%s\n' "$GUARD_LINE"; sed -n '/^ExecStartPre=-\/sbin\/ip link delete/,$p' "$f"; } > "$f.new"
  mv -f "$f.new" "$f"
  chmod 644 "$f"
}

# managed raw/ping tunnels that claim the same tun device or /24 (stopped or not)
dup_report() {
  local a b ka kb ta tb na nb found=1
  local -a all
  mapfile -t all < <(tunnels_list)
  for a in "${all[@]}"; do
    ka=$(conf_get "$BASE/$a/install.conf" carrier)
    case "$ka" in raw|ping|ping6|ping6-6in4) ;; *) continue ;; esac
    ta=$(conf_get "$BASE/$a/install.conf" tun)
    na=$(conf_get "$BASE/$a/install.conf" net)
    for b in "${all[@]}"; do
      [[ "$a" < "$b" ]] || continue
      kb=$(conf_get "$BASE/$b/install.conf" carrier)
      case "$kb" in raw|ping|ping6|ping6-6in4) ;; *) continue ;; esac
      tb=$(conf_get "$BASE/$b/install.conf" tun)
      nb=$(conf_get "$BASE/$b/install.conf" net)
      if { [ -n "$ta" ] && [ "$ta" = "$tb" ]; } || { [ -n "$na" ] && [ "$na" = "$nb" ]; }; then
        say "${C_YE}$a and $b claim the same tun device or /24: only one of them can run; remove the other (Tunnel Management -> 2)${C_RST}" >&2
        found=0
      fi
    done
  done
  return "$found"
}

# Return 0 and print reason if $TUN or $NET.0/24 is held by a live kernel interface outside $SLUG.
live_tun_conflict() {
  command -v ip >/dev/null 2>&1 || return 1
  if systemctl is-active --quiet "waterwall@$SLUG" 2>/dev/null; then return 1; fi
  if ip link show "$TUN" >/dev/null 2>&1; then
    say "interface $TUN already exists here and $SLUG is not running it (a leftover? ip link delete $TUN)" >&2
    return 0
  fi
  if ip -4 -o addr show 2>/dev/null | awk -v n="$NET." -v t="$TUN" '$2 != t && index($4, n) == 1 { f = 1 } END { exit !f }'; then
    say "another interface on this box already holds $NET.0/24" >&2
    return 0
  fi
  return 1
}

# BBR across reboots
# Persist BBR only when already active, tagged with BBR_MARK so uninstall leaves user sysctl files alone.
BBR_MARK="# written by ww-install: keep BBR across reboots"

bbr_persist_needed() {   # 0 when persist_bbr would write something
  [ "${no_bbr_persist:-0}" = 1 ] && return 1
  [ -d /etc/sysctl.d ] && [ -d /etc/modules-load.d ] || return 1
  [ "$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null)" = bbr ] || return 1
  [ -f /etc/sysctl.d/99-waterwall-bbr.conf ] && [ -f /etc/modules-load.d/tcp_bbr.conf ] && return 1
  return 0
}

persist_bbr() {
  bbr_persist_needed || return 0
  if [ ! -f /etc/modules-load.d/tcp_bbr.conf ]; then
    printf '%s\ntcp_bbr\n' "$BBR_MARK" > /etc/modules-load.d/tcp_bbr.conf
    chmod 644 /etc/modules-load.d/tcp_bbr.conf
  fi
  if [ ! -f /etc/sysctl.d/99-waterwall-bbr.conf ]; then
    printf '%s\nnet.ipv4.tcp_congestion_control = bbr\n' "$BBR_MARK" > /etc/sysctl.d/99-waterwall-bbr.conf
    chmod 644 /etc/sysctl.d/99-waterwall-bbr.conf
  fi
  say "    BBR is active here: kept across reboots (/etc/sysctl.d/99-waterwall-bbr.conf, /etc/modules-load.d/tcp_bbr.conf)"
}

forget_bbr() {   # last tunnel removed: drop only the files this installer wrote
  local f
  for f in /etc/sysctl.d/99-waterwall-bbr.conf /etc/modules-load.d/tcp_bbr.conf; do
    if [ -f "$f" ] && [ "$(head -1 "$f")" = "$BBR_MARK" ]; then rm -f "$f"; fi
  done
}

install_watchdog() {
  install_guard

  cat > /usr/local/bin/ww-watchdog <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
slug="${1:-}"
[ -n "$slug" ] || exit 0
conf="/etc/waterwall/$slug/install.conf"
[ -f "$conf" ] || exit 0

cg() { sed -n "s/^$2=//p;T;q" "$1" 2>/dev/null || true; }
role=$(cg "$conf" role)
carrier=$(cg "$conf" carrier)
peer=$(cg "$conf" peer)
port=$(cg "$conf" port)
net=$(cg "$conf" net)
tun=$(cg "$conf" tun)

unit="waterwall@$slug.service"
if ! systemctl is-active --quiet "$unit" 2>/dev/null; then
  mkdir -p /run/waterwall
  printf 'status=inactive\nlinks=0\nrtt=-\nlast_check=%s\nfail_count=0\n' "$(date +%s)" > "/run/waterwall/$slug.health"
  exit 0
fi

links=0
rtt="-"
ok=0
unknown=0
reason=""

case "$carrier" in
  raw|ping|ping6|ping6-6in4)
    peer_tun=""
    if [ "$role" = entry ]; then peer_tun="$net.2"; else peer_tun="$net.1"; fi
    if [ -n "$tun" ] && [ -n "$(ip -4 -o addr show dev "$tun" up 2>/dev/null || true)" ]; then
      links=$(ss -an -t 2>/dev/null | awk -v p=":$port" -v h="$net." '
        function ipm(f, h) { sub(/^\[/, "", f); sub(/^::ffff:/, "", f); sub(/\]:/, ":", f); return h == "" || index(f, h) == 1 }
        $1 == "ESTAB" && ($4 ~ p"$" || $5 ~ p"$") && (ipm($4, h) || ipm($5, h)) {c++}
        END{print c+0}') || links=0
      case "$carrier" in
        ping|ping6|ping6-6in4)
          # Ping/Ping6 carry any inner IPv4 packet, so an ICMP echo here really crosses the carrier.
          pout=$(ping -c 1 -W 2 -I "$tun" "$peer_tun" 2>/dev/null || true)
          ;;
        *)
        # Raw IpManipulator swaps TCP only, so probe with a TCP connect across the tun instead of ICMP.
        t0=$(date +%s%N)
        prc=0
        # Probe closed port 9 (RST) so exit does not open dead connections into peers_inbound.
        perr=$(LC_ALL=C timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/9"' _ "$peer_tun" 2>&1) || prc=$?
        if [ "$prc" -eq 0 ] || case "$perr" in *"Connection refused"*) true ;; *) false ;; esac; then
          ok=1
          t1=$(date +%s%N)
          case "$t0:$t1" in *[!0-9:]*) rtt="1ms" ;; *) rtt="$(( (t1 - t0) / 1000000 ))ms" ;; esac
        fi
        pout=""
        ;;
      esac
      if printf '%s' "$pout" | grep -q '1 received'; then
        ok=1
        rtt=$(printf '%s' "$pout" | sed -n 's/.*min\/avg\/max\/mdev = [0-9.]*\/\([0-9.]*\).*/\1ms/p')
        [ -n "$rtt" ] || rtt="1.0ms"
      fi
      # When tun ICMP is filtered, treat live carrier sockets as healthy and take RTT from ss.
      if [ "$links" -gt 0 ]; then
        ok=1
        if [ "$rtt" = "-" ]; then
          trtt=$(ss -tin state established dst "$peer_tun" "( sport = :$port or dport = :$port )" 2>/dev/null | grep -o 'rtt:[0-9.]*' | head -1 | cut -d: -f2 || true)
          [ -n "$trtt" ] && rtt="${trtt}ms"
        fi
      fi
    fi
    ;;
  udp|enet|gns)
    # Report oversized udp misc.mtu (> outgoing interface MTU) as a warning rather than restarting.
    dmtu=$(grep -oE '"mtu": *[0-9]+' "/etc/waterwall/$slug/core.json" 2>/dev/null | head -1 | grep -oE '[0-9]+$' || true)
    ip_fam=-4
    case "$peer" in *:*) ip_fam=-6 ;; esac
    dev=$(ip "$ip_fam" route get "$peer" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}' || true)
    imtu=""
    [ -z "$dev" ] || imtu=$(cat "/sys/class/net/$dev/mtu" 2>/dev/null || true)
    if [ -n "$dmtu" ] && [ -n "$imtu" ] && [ "$dmtu" -gt "$imtu" ]; then
      reason="udp datagrams of $dmtu bytes exceed the $dev MTU $imtu; run ww-install.sh --set-mtu $imtu --name $slug on both ends"
    fi
    if [ "$role" = entry ]; then
      # the entry UdpListener is unconnected, so only conntrack sees the peer's flows;
      # without it nothing here can count them, which is unknown, not dead
      if [ -r /proc/net/nf_conntrack ]; then
        links=$(awk -v p="$port" -v h="$peer" '
          function exp6(ip,   parts,lp,rp,nl,nr,nz,out,i,g) {
            ip = tolower(ip)
            if (index(ip, "::")) {
              split(ip, parts, "::")
              nl = parts[1] != "" ? split(parts[1], lp, ":") : 0
              nr = parts[2] != "" ? split(parts[2], rp, ":") : 0
              nz = 8 - nl - nr; out = ""
              for (i = 1; i <= nl; i++) { g = substr("0000" lp[i], length(lp[i]) + 1); out = (out != "" ? out ":" : "") g }
              for (i = 1; i <= nz; i++) { out = (out != "" ? out ":" : "") "0000" }
              for (i = 1; i <= nr; i++) { g = substr("0000" rp[i], length(rp[i]) + 1); out = (out != "" ? out ":" : "") g }
              return out
            }
            nl = split(ip, lp, ":"); out = ""
            for (i = 1; i <= nl; i++) { g = substr("0000" lp[i], length(lp[i]) + 1); out = (out != "" ? out ":" : "") g }
            return out
          }
          BEGIN { he = index(h, ":") ? exp6(h) : "" }
          / udp / && (index($0, "src=" h " ") || (he != "" && index($0, "src=" he " "))) && index($0, "dport=" p " ") {c++}
          END{print c+0}' /proc/net/nf_conntrack 2>/dev/null || true)
        links=${links:-0}
        [ "$links" -gt 0 ] && ok=1
      else
        links="?"
        unknown=1
      fi
    else
      links=$(ss -an -u 2>/dev/null | awk -v p=":$port" -v h="${peer:+$peer:}" '
        function ipm(f, h) { sub(/^\[/, "", f); sub(/^::ffff:/, "", f); sub(/\]:/, ":", f); return h == "" || index(f, h) == 1 }
        $1 == "ESTAB" && ($4 ~ p"$" || $5 ~ p"$") && (ipm($4, h) || ipm($5, h)) {c++}
        END{print c+0}') || links=0
      [ "$links" -gt 0 ] && ok=1
    fi
    ;;
  *) # tcp
    links=$(ss -an -t 2>/dev/null | awk -v p=":$port" -v h="${peer:+$peer:}" '
      function ipm(f, h) { sub(/^\[/, "", f); sub(/^::ffff:/, "", f); sub(/\]:/, ":", f); return h == "" || index(f, h) == 1 }
      $1 == "ESTAB" && ($4 ~ p"$" || $5 ~ p"$") && (ipm($4, h) || ipm($5, h)) {c++}
      END{print c+0}') || links=0
    if [ "$links" -gt 0 ]; then
      ok=1
      peer_dst=$peer
      case "$peer_dst" in *:*) peer_dst="[$peer_dst]" ;; esac
      rtt=$(ss -tin dst "$peer_dst" "( sport = :$port or dport = :$port )" 2>/dev/null | grep -o 'rtt:[0-9.]*' | head -1 | cut -d: -f2 || true)
      if [ -n "$rtt" ]; then rtt="${rtt}ms"; else rtt="-"; fi
    fi
    ;;
esac

prev_fails=0
hfile="/run/waterwall/$slug.health"
if [ -f "$hfile" ]; then
  prev_fails=$(cg "$hfile" fail_count)
  case "$prev_fails" in ''|0?*|*[!0-9]*) prev_fails=0 ;; esac
fi

# Warnings and unknown health do not increment fail_count or trigger restarts.
if [ -n "$reason" ]; then
  status="warning"
  fail_count=0
elif [ "$unknown" -eq 1 ]; then
  status="unknown"
  fail_count=0
elif [ "$ok" -eq 1 ]; then
  status="healthy"
  fail_count=0
else
  status="unhealthy"
  fail_count=$((prev_fails + 1))
fi

mkdir -p /run/waterwall
{
  printf 'status=%s\n' "$status"
  printf 'links=%s\n' "$links"
  printf 'rtt=%s\n' "$rtt"
  printf 'last_check=%s\n' "$(date +%s)"
  printf 'fail_count=%s\n' "$fail_count"
  [ -z "$reason" ] || printf 'reason=%s\n' "$reason"
} > "$hfile"

# Keep restart timestamps outside .health so every-minute rewrites do not wipe the 300s cooldown.
rfile="/run/waterwall/$slug.restart"
efile="/run/waterwall/$slug.everhealthy"
if [ "$status" = healthy ]; then : > "$efile"; fi
if [ "$fail_count" -ge 3 ]; then
  now=$(date +%s)
  last=$(cat "$rfile" 2>/dev/null || true)
  case "$last" in ''|0?*|*[!0-9]*) last=0 ;; esac
  # Restart only tunnels seen healthy at least once and lacking a no-watchdog marker.
  if [ -f "$efile" ] && [ ! -f "/etc/waterwall/$slug/no-watchdog" ] && [ $((now - last)) -ge 300 ]; then
    systemctl restart "$unit" || true
    printf '%s\n' "$now" > "$rfile"
  fi
  sed -i 's/^fail_count=.*/fail_count=0/' "$hfile"
fi
EOF
  chmod 755 /usr/local/bin/ww-watchdog

  cat > "$UNITDIR/waterwall-watchdog@.service" <<'EOF'
[Unit]
Description=WaterWall tunnel watchdog for %i
After=waterwall@%i.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/ww-watchdog %i
EOF
  chmod 644 "$UNITDIR/waterwall-watchdog@.service"

  cat > "$UNITDIR/waterwall-watchdog@.timer" <<'EOF'
[Unit]
Description=WaterWall tunnel watchdog timer for %i

[Timer]
OnBootSec=30s
OnUnitActiveSec=20s
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF
  chmod 644 "$UNITDIR/waterwall-watchdog@.timer"
}

# Under Restart=always, require the same non-zero MainPID across 2s before calling the unit up.
unit_stable() {   # unit
  local p1 p2
  p1=$(systemctl show -p MainPID --value "$1" 2>/dev/null) || p1=""
  sleep 2
  p2=$(systemctl show -p MainPID --value "$1" 2>/dev/null) || p2=""
  [ -n "$p1" ] && [ "$p1" != 0 ] && [ "$p1" = "$p2" ] && systemctl is-active --quiet "$1"
}

# Reset systemd's start-rate counter before restarting a restored config.
restart_restored() {   # unit
  systemctl reset-failed "$1" 2>/dev/null || true
  systemctl restart "$1" || true
}

# Put a tunnel's files back from the copies install_all took before it rewrote them.
restore_run() {   # nodes-backup core-backup conf-backup had-dropin old-dropin-text
  local dd="$UNITDIR/waterwall@$SLUG.service.d"
  [ -z "$1" ] || cp -f "$1" "$DIR/nodes.json"
  [ -z "$2" ] || cp -f "$2" "$DIR/core.json"
  [ -z "$3" ] || cp -f "$3" "$DIR/install.conf"
  if [ "$4" = 1 ]; then
    mkdir -p "$dd"
    chmod 755 "$dd"
    printf '%s\n' "$5" > "$dd/tun.conf"
    chmod 644 "$dd/tun.conf"
  else
    rm -f "$dd/tun.conf"
    rmdir "$dd" 2>/dev/null || true
  fi
  return 0
}

install_all() {
  local src nodes core sha others was b_nodes b_core b_conf had_dropin=0 old_dropin="" jr=0
  # a tunnel that is up now must still be up when this run ends (see the end)
  was=$(systemctl is-active "$UNIT" 2>/dev/null) || was=""
  if [ -f "$UNITDIR/waterwall@$SLUG.service.d/tun.conf" ]; then
    had_dropin=1
    old_dropin=$(cat "$UNITDIR/waterwall@$SLUG.service.d/tun.conf")
  fi
  mkdir -p "$DIR"
  chmod 700 "$BASE" "$DIR"
  src=$(resolve_binary)
  resolved_bin=$src
  if [ "$role" = entry ]; then nodes=$(entry_nodes); else nodes=$(exit_nodes); fi
  core_tune_set
  core=$(core_json)

  printf '%s\n' "$nodes" > "$DIR/nodes.json.new"
  if [ "$bench" != 1 ] && [ -f "$DIR/nodes.json" ]; then
    if { [ "$role" = entry ] && [ "$cli_set_users_port" = 0 ] && [ "$cli_set_users_addr" = 0 ]; } \
       || { [ "$role" = exit ] && [ "$cli_set_exit" = 0 ]; }; then
      preserve_nodes_ports "$DIR/nodes.json" "$DIR/nodes.json.new" "$role"
    fi
  fi
  # never restart a tunnel onto a file that does not parse, or touch live files before binary swap
  json_ok "$DIR/nodes.json.new" && jr=0 || jr=$?
  if [ "$jr" = 1 ]; then
    rm -f "$DIR/nodes.json.new"
    die "$SLUG: the generated nodes.json is not valid JSON; kept the previous config and did not restart"
  fi
  if ! cmp -s "$src" "$BIN"; then
    replace_bin "$src" || { rm -f "$DIR/nodes.json.new"; die "could not install the new binary as $BIN"; }
    others=$(tunnels_list | grep -cvx "$SLUG" || true)
    if [ "$others" -gt 0 ]; then
      if ver_ge "$(bin_version "$BIN")" 1.5.4; then udp_rename_others "$SLUG"; fi
      say "    binary updated (the previous one is kept as $BIN.prev): restart the other tunnels to apply it" >&2
    fi
  fi
  rm -rf "$BASE/.staging"

  backup "$DIR/nodes.json";   b_nodes=$BACKUP
  backup "$DIR/core.json";    b_core=$BACKUP
  backup "$DIR/install.conf"; b_conf=$BACKUP
  printf '%s\n' "$core" > "$DIR/core.json"
  mv -f "$DIR/nodes.json.new" "$DIR/nodes.json"
  printf '%s\n' "$(unit_file)" > "$TEMPLATE"
  chmod 644 "$TEMPLATE"
  if is_tun_kind; then
    mkdir -p "$UNITDIR/waterwall@$SLUG.service.d"
    chmod 755 "$UNITDIR/waterwall@$SLUG.service.d"
    printf '%s\n' "$(dropin_file)" > "$UNITDIR/waterwall@$SLUG.service.d/tun.conf"
    chmod 644 "$UNITDIR/waterwall@$SLUG.service.d/tun.conf"
  else
    rm -f "$UNITDIR/waterwall@$SLUG.service.d/tun.conf"
    rmdir "$UNITDIR/waterwall@$SLUG.service.d" 2>/dev/null || true
  fi
  sha=$(sha256sum "$BIN" | cut -d' ' -f1)

  bin_sha=$sha
  # record what the binary reports, not the pin: --bin can install another release
  installed_ww_version=$(bin_version "$BIN")
  installed_ww_version=${installed_ww_version:+v$installed_ww_version}
  write_state

  install_watchdog
  systemctl daemon-reload
  systemctl enable --quiet "$UNIT" 2>/dev/null || true
  systemctl restart "$UNIT" || true
  systemctl enable --quiet "waterwall-watchdog@$SLUG.timer" 2>/dev/null || true
  systemctl start "waterwall-watchdog@$SLUG.timer" 2>/dev/null || true
  # WaterWall flips BBR on during its first seconds; record it once it has
  sleep 3
  persist_bbr
  # Roll back to backups if a previously active tunnel fails stability check after rewrite.
  if [ "$was" = active ] && [ -n "$b_nodes" ] && ! unit_stable "$UNIT"; then
    say "${C_RE}$SLUG did not come back with the new settings${C_RST}. Last log lines:" >&2
    journalctl -u "$UNIT" --no-pager -n 15 >&2 || true
    restore_run "$b_nodes" "$b_core" "$b_conf" "$had_dropin" "$old_dropin"
    systemctl daemon-reload
    restart_restored "$UNIT"
    die "$SLUG: restored the previous config and restarted the tunnel on it. Kept the shared binary: if this run replaced it, the earlier one is $BIN.prev"
  fi
}

# Per-tunnel views

count_links() {
  local n host="" proto=-t
  case "$kind" in
    raw|ping|ping6|ping6-6in4) [ -n "$NET" ] && host="$NET." ;;
    *)                         [ -n "$peer" ] && host="$peer:" ;;
  esac
  if is_udp_kind; then proto=-u; fi
  if is_udp_kind && [ "$role" = entry ]; then
    # Entry UdpListener is unconnected, so read peer flows from nf_conntrack; missing conntrack reports '?'.
    if [ ! -r /proc/net/nf_conntrack ]; then printf '?'; return 0; fi
    local he=""
    ! is_ipv6 "$peer" || he=$(expand_ipv6 "$peer")
    n=$(awk -v p="$port" -v h="$peer" -v he="$he" '
      / udp / && (index($0, "src=" h " ") || (he != "" && index($0, "src=" he " "))) && index($0, "dport=" p " ") {c++}
      END{print c+0}' /proc/net/nf_conntrack 2>/dev/null) || n=0
    printf '%s' "${n:-0}"
    return 0
  fi
  # index() matches literally; ipm() anchors the IP prefix at field start or ::ffff:
  n=$(ss -an "$proto" 2>/dev/null | awk -v p=":$port" -v h="$host" '
    function ipm(f, h) { sub(/^\[/, "", f); sub(/^::ffff:/, "", f); sub(/\]:/, ":", f); return h == "" || index(f, h) == 1 }
    $1 == "ESTAB" && ($4 ~ p"$" || $5 ~ p"$") && (ipm($4, h) || ipm($5, h)) {c++}
    END{print c+0}') || n=0
  printf '%s' "${n:-0}"
}

wait_for_links() {
  local n tries=0
  while [ "$tries" -lt 6 ]; do
    n=$(count_links)
    case "$n" in '?') printf '?'; return 0 ;; 0) ;; *) printf '%s' "$n"; return 0 ;; esac
    sleep 1
    tries=$((tries + 1))
  done
  printf '0'
}

carrier_label() {
  case "$kind" in
    raw)        printf 'raw %s (proto %s)' "$(proto_label)" "$proto" ;;
    ping)       printf 'ping (real ICMP echo, IPv4)' ;;
    ping6)      printf 'ping6 direct (ICMPv6-in-IPv4, proto 58)' ;;
    ping6-6in4) printf 'ping6 6in4 (IPv6-in-IPv4, proto 41)' ;;
    enet)       printf 'enet (UDP)' ;;
    gns)        printf 'gns (Steam UDP)' ;;
    rtmp)       printf 'rtmp (TCP)' ;;
    *)          printf '%s' "$kind" ;;
  esac
}

live_dashboard() {
  local once=${1:-0}
  local list=() s conf car_t pro_t peer_t tun_t
  local state state_pad stc links rtt spd health hc c_disp hfile
  local bfile now_ts cur_bytes prev_ts prev_bytes dt diff spd_val
  local rx tx key bench_cand why

  if [ "$once" != 1 ] && [ -t 1 ]; then
    trap 'printf "\033[?1049l"' EXIT
    trap 'printf "\033[?1049l"; exit 130' INT
    trap 'printf "\033[?1049l"; exit 143' TERM
    printf '\033[?1049h\033[H'
  fi

  while :; do
    list=()
    for s in "$BASE"/*/; do
      [ -f "$s/install.conf" ] || continue
      list+=("$(basename "$s")")
    done

    if [ "$once" != 1 ] && [ -t 1 ]; then
      printf '\033[H\033[2J'
    fi
    banner
    say "Fleet Status (press [r] to refresh, [t] test tunnel, [q] back to menu)"
    say "-----------------------------------------------------------------------------------------"
    printf '%-14s %-10s %-16s %-9s %-6s %-8s %-10s %s\n' "Tunnel" "Carrier" "Peer" "State" "Links" "RTT" "Speed" "Health"
    say "-----------------------------------------------------------------------------------------"

    if [ "${#list[@]}" -eq 0 ]; then
      say "  (no tunnels installed yet)"
    fi

    now_ts=$(date +%s)

    for s in "${list[@]}"; do
      conf="$BASE/$s/install.conf"
      car_t=$(conf_get "$conf" carrier)
      pro_t=$(conf_get "$conf" proto)
      peer_t=$(conf_get "$conf" peer)
      tun_t=$(conf_get "$conf" tun)

      if systemctl is-active --quiet "waterwall@$s.service" 2>/dev/null; then
        state="active"
      else
        state="inactive"
      fi
      printf -v state_pad '%-9s' "$state"
      if [ "$state" = active ]; then
        stc="${C_GR}${state_pad}${C_RST}"
      else
        stc="${C_RE}${state_pad}${C_RST}"
      fi

      c_disp="$car_t"
      if [ "$car_t" = raw ] && [ -n "$pro_t" ]; then
        c_disp=$(proto_label "$pro_t")
        case "$c_disp" in proto-*) c_disp="raw-$pro_t" ;; *) c_disp="$c_disp($pro_t)" ;; esac
      elif [ "$car_t" = ping6 ]; then
        c_disp="ping6(58)"
      elif [ "$car_t" = ping6-6in4 ]; then
        c_disp="6in4(41)"
      fi

      links="-"
      rtt="-"
      health="unknown"
      hc="-"
      why=""
      hfile="/run/waterwall/$s.health"
      if [ -f "$hfile" ]; then
        health=$(conf_get "$hfile" status)
        links=$(conf_get "$hfile" links)
        rtt=$(conf_get "$hfile" rtt)
        why=$(conf_get "$hfile" reason)
      else
        if [ "$state" = active ]; then
          health="active"
          links="?"
        else
          health="stopped"
          links="0"
        fi
      fi

      case "$health" in
        healthy)   hc="${C_GR}healthy${C_RST}" ;;
        unhealthy) hc="${C_RE}unhealthy${C_RST}" ;;
        active)    hc="${C_GR}active${C_RST}" ;;
        *)         hc="${C_YE}${health:-inactive}${C_RST}" ;;
      esac

      spd="-"
      cur_bytes=0
      if is_tun_kind "$car_t" && [ -n "$tun_t" ] && [ -d "/sys/class/net/$tun_t/statistics" ]; then
        rx=$(cat "/sys/class/net/$tun_t/statistics/rx_bytes" 2>/dev/null || echo 0)
        tx=$(cat "/sys/class/net/$tun_t/statistics/tx_bytes" 2>/dev/null || echo 0)
        case "$rx" in ''|0?*|*[!0-9]*) rx=0 ;; esac
        case "$tx" in ''|0?*|*[!0-9]*) tx=0 ;; esac
        cur_bytes=$((rx + tx))
      fi

      bfile="/run/waterwall/$s.bytes"
      if [ "$cur_bytes" -gt 0 ]; then
        if [ -f "$bfile" ]; then
          prev_ts=0; prev_bytes=0
          read -r prev_ts prev_bytes < "$bfile" || true
          case "$prev_ts" in ''|0?*|*[!0-9]*) prev_ts=0 ;; esac
          case "$prev_bytes" in ''|0?*|*[!0-9]*) prev_bytes=0 ;; esac
          dt=$((now_ts - prev_ts))
          if [ "$dt" -ge 1 ]; then
            diff=$((cur_bytes - prev_bytes))
            if [ "$diff" -eq 0 ]; then
              spd="0 B/s"
            elif [ "$diff" -gt 0 ]; then
              spd_val=$((diff / dt))
              if [ "$spd_val" -lt 1024 ]; then
                spd="<1 KB/s"
              elif [ "$spd_val" -lt 1048576 ]; then
                spd="$((spd_val / 1024)) KB/s"
              else
                spd="$((spd_val / 1048576)) MB/s"
              fi
            fi
          fi
        fi
        # --status (once) is a read-only view: only the interactive dashboard keeps a speed sample
        if [ "$once" != 1 ]; then
          mkdir -p /run/waterwall
          printf '%s %s\n' "$now_ts" "$cur_bytes" > "$bfile"
        fi
      fi

      printf '%-14s %-10s %-16s %b %-6s %-8s %-10s %b\n' \
        "$s" "$c_disp" "${peer_t:--}" "$stc" "$links" "$rtt" "$spd" "$hc"
      # the watchdog says why when it knows (a udp datagram size the link cannot carry)
      [ -z "$why" ] || say "    ${C_YE}$why${C_RST}"
    done
    say "-----------------------------------------------------------------------------------------"

    if [ "$once" = 1 ] || ! [ -t 1 ]; then
      return 0
    fi

    key=""
    read -rsn1 -t 2 key || true
    case "$key" in
      q|Q)
        printf '\033[?1049l'
        trap - EXIT INT TERM
        return 0
        ;;
      r|R)
        continue
        ;;
      t|T|b|B)
        printf '\033[?1049l'
        if [ "${#list[@]}" -gt 0 ]; then
          say ""
          bench_cand=$(ask "Test which tunnel? (${list[*]})" "${list[0]}")
          if valid_slug "$bench_cand" && [ -f "$BASE/$bench_cand/install.conf" ]; then
            load_tunnel "$bench_cand"
            test_tunnel
          else
            say "no such tunnel: $bench_cand"
          fi
          read -r -p "Press Enter to return to dashboard..." _ 2>/dev/null || true
        fi
        printf '\033[?1049h\033[H'
        continue
        ;;
    esac
  done
}

show_log() {
  local key filter_flag mode
  filter_flag=""
  mode="All"

  if [ -t 1 ]; then
    trap 'printf "\033[?1049l"' EXIT
    trap 'printf "\033[?1049l"; exit 130' INT
    trap 'printf "\033[?1049l"; exit 143' TERM
    printf '\033[?1049h\033[H'
  fi

  while :; do
    if [ -t 1 ]; then
      printf '\033[H\033[2J'
    fi
    banner
    say "Live Log: waterwall@$SLUG.service [Filter: $mode]"
    say "Hotkeys: [a] all logs   [e] errors/warnings only   [q] back to menu"
    say "-----------------------------------------------------------------------------------------"
    if [ -n "$filter_flag" ]; then
      journalctl -u "$UNIT" -n 35 --no-pager -p warning 2>/dev/null || true
    else
      journalctl -u "$UNIT" -n 35 --no-pager 2>/dev/null || true
    fi
    say "-----------------------------------------------------------------------------------------"

    if ! [ -t 1 ]; then
      return 0
    fi

    key=""
    read -rsn1 -t 2 key || true
    case "$key" in
      q|Q)
        printf '\033[?1049l'
        trap - EXIT INT TERM
        return 0
        ;;
      e|E)
        filter_flag="-p warning"
        mode="Errors/Warnings"
        ;;
      a|A)
        filter_flag=""
        mode="All"
        ;;
    esac
  done
}

pairing_cmd() {
  local cmd lip="${local_ip:-}"
  if [ -z "$lip" ]; then lip=$(detect_peer_local_ip); fi
  cmd="--name $SLUG --peer ${lip:-<THIS_BOX_IP>} --port $port"
  cmd="$cmd --carrier $(carrier_arg)"
  if [ -n "$sdst" ]; then cmd="$cmd --spoof-src $sdst"; fi
  if [ -n "$ssrc" ]; then cmd="$cmd --spoof-dst $ssrc"; fi
  cmd="$cmd --reality $reality --encrypt $encrypt"
  if [ "${pkt_encrypt:-off}" = on ]; then cmd="$cmd --pkt-encrypt on"; fi
  if [ -n "$pass" ]; then cmd="$cmd --pass $pass"; fi
  if [ -n "$workers" ]; then cmd="$cmd --workers $workers"; fi
  if [ -n "$opaque" ]; then cmd="$cmd --opaque $opaque"; fi
  local def_mtu
  def_mtu=$(default_mtu)
  if [ "${MTU:-$def_mtu}" != "$def_mtu" ]; then cmd="$cmd --mtu $MTU"; fi
  if [ "$bench" = 1 ]; then
    cmd="$cmd --bench"
    [ "$BENCH_MB" = 20 ] || cmd="$cmd --bench-mb $BENCH_MB"
  fi
  if [ -n "$NET" ] && is_tun_kind; then cmd="$cmd --net $NET"; fi
  if [ "$bench" != 1 ]; then
    if [ "${updating_existing:-0}" = 1 ]; then
      if [ "${cli_set_users_port:-0}" = 1 ] && [ -n "$users_port" ]; then cmd="$cmd --users-port $users_port"; fi
      if [ "${cli_set_exit:-0}" = 1 ] && [ -n "$exit_target" ]; then cmd="$cmd --exit $exit_target"; fi
    else
      if [ -n "$users_port" ]; then cmd="$cmd --users-port $users_port"; fi
      if [ -n "$exit_target" ]; then cmd="$cmd --exit $exit_target"; fi
    fi
  fi
  if [ -n "$sni" ]; then cmd="$cmd --sni $sni"; fi
  if [ "$bench" != 1 ] && [ "${updating_existing:-0}" = 1 ]; then
    cmd="--min-rev ${SCRIPT_REV:-5} $cmd"
  fi
  printf '%s' "$cmd"
}

pairing() {
  local other
  other="exit"
  [ "$role" = entry ] || other=entry
  say ""
  say "run this on the $other box:"
  say ""
  say "  ${C_CY}bash ww-install.sh $other $(pairing_cmd)${C_RST}"
  say ""
}

# Shared note telling the operator to update ww-install.sh on the peer if --min-rev fails.
peer_update_hint() {   # other-role
  local other=$1
  if [ -n "${SCRIPT_SHA:-}" ]; then
    say "if $other says 'unknown argument: --min-rev' or 'too old', update ww-install.sh there first:"
    say "  curl -fsSLO ${WW_MIRROR_BASE:-https://raw.githubusercontent.com/retro1878/ww-install/main}/ww-install.sh && echo '$SCRIPT_SHA  ww-install.sh' | sha256sum -c -"
    say ""
  else
    say "if $other says 'unknown argument: --min-rev' or 'too old', update ww-install.sh there first."
  fi
}

# Command for the other server after converting Reality / encryption layers in place.
# Intentionally omits --users-port and --exit so the peer preserves its own ports.
layer_pairing() {
  local other="exit" def_mtu cmd=""
  [ "$role" = entry ] || other=entry
  def_mtu=$(default_mtu)
  cmd="--min-rev ${SCRIPT_REV:-5} --name $SLUG --reality $reality --encrypt $encrypt"
  if [ "${pkt_encrypt:-off}" = on ]; then cmd="$cmd --pkt-encrypt on"; fi
  if [ "${MTU:-$def_mtu}" != "$def_mtu" ]; then cmd="$cmd --mtu $MTU"; fi
  if [ -n "$pass" ] && { [ "$reality" = on ] || [ "$encrypt" = on ] || [ "${pkt_encrypt:-off}" = on ]; }; then
    cmd="$cmd --pass $pass"
  fi
  if [ "$reality" = on ] && [ -n "$sni" ]; then cmd="$cmd --sni $sni"; fi
  say ""
  say "run this on the $other box (preserves its existing ports; change --name if different there):"
  say ""
  say "  ${C_CY}bash ww-install.sh $cmd${C_RST}"
  say ""
  peer_update_hint "$other"
  say "(or on the $other box, use Tunnel Management -> 3 -> 3)"
}

# Command for the other server after updating peer/local IPs in place (swaps sides).
ip_pairing() {   # old-peer new-peer old-lip new-lip old-ssrc new-ssrc old-sdst new-sdst
  local old_p=$1 new_p=$2 old_l=$3 new_l=$4 old_ss=$5 new_ss=$6 old_sd=$7 new_sd=$8
  local other="exit" cmd=""
  [ "$role" = entry ] || other=entry
  if [ -n "$new_l" ] && [ "$new_l" != "$old_l" ]; then cmd="$cmd --peer $new_l"; fi
  if [ -n "$new_p" ] && [ "$new_p" != "$old_p" ]; then cmd="$cmd --local-ip $new_p"; fi
  if [ -n "$new_ss" ] && [ "$new_ss" != "$old_ss" ]; then cmd="$cmd --spoof-dst $new_ss"; fi
  if [ -n "$new_sd" ] && [ "$new_sd" != "$old_sd" ]; then cmd="$cmd --spoof-src $new_sd"; fi
  [ -n "$cmd" ] || return 0
  say ""
  say "run this on the $other box (preserves its ports and layers; change --name if different there):"
  say ""
  say "  ${C_CY:-}bash ww-install.sh --min-rev ${SCRIPT_REV:-5} --set-ip --name $SLUG$cmd${C_RST:-}"
  say ""
  peer_update_hint "$other"
  say "(or on the $other box, use Tunnel Management -> 3 -> 4)"
}

# Command for the other server after changing the carrier in place.
# Intentionally omits --users-port and --exit so the peer preserves its own ports.
carrier_pairing() {   # [layers_changed=0|1]
  local layers_changed=${1:-0} other="exit" def_mtu cmd=""
  [ "$role" = entry ] || other=entry
  def_mtu=$(default_mtu)
  cmd="--min-rev ${SCRIPT_REV:-5} --name $SLUG --carrier $(carrier_arg)"
  if is_raw; then
    [ -z "$ssrc" ] || cmd="$cmd --spoof-dst $ssrc"
    [ -z "$sdst" ] || cmd="$cmd --spoof-src $sdst"
  fi
  if is_ping_kind && [ -n "$opaque" ]; then
    cmd="$cmd --opaque $opaque"
  fi
  if [ "$layers_changed" = 1 ]; then
    cmd="$cmd --reality $reality --encrypt $encrypt"
    [ "${pkt_encrypt:-off}" != on ] || cmd="$cmd --pkt-encrypt on"
    if [ "${MTU:-$def_mtu}" != "$def_mtu" ]; then cmd="$cmd --mtu $MTU"; fi
    if [ -n "$pass" ] && { [ "$reality" = on ] || [ "$encrypt" = on ] || [ "${pkt_encrypt:-off}" = on ]; }; then
      cmd="$cmd --pass $pass"
    fi
    if [ "$reality" = on ] && [ -n "$sni" ]; then cmd="$cmd --sni $sni"; fi
  fi
  say ""
  say "run this on the $other box (preserves its existing ports; change --name if different there):"
  say ""
  say "  ${C_CY}bash ww-install.sh $cmd${C_RST}"
  say ""
  peer_update_hint "$other"
  say "(or on the $other box, use Tunnel Management -> 3 -> 5)"
}

test_tunnel() {
  local n out
  n=$(count_links)
  say ""
  say "carrier links : $n"
  if [ "$role" = entry ]; then
    if ! command -v curl >/dev/null 2>&1; then
      say "curl is required to test the HTTP endpoint"
      return 1
    fi
    local uhost=${users_addr:-127.0.0.1}
    [ "$uhost" = "0.0.0.0" ] && uhost=127.0.0.1
    if out=$(curl -fsS --max-time 8 "http://$uhost:${users_port:-21112}/" 2>/dev/null); then
      say "${C_GR}tunnel works${C_RST}: ${out%%$'\n'*}"
      if [ "$n" = 0 ]; then say "(the link counter reads 0, but traffic is flowing)"; fi
    else
      say "${C_YE}no answer through the tunnel${C_RST}"
      if [ "$n" = 0 ]; then say "no carrier links either - the other side is not connected"
      else say "links are up, so the exit service is down or not HTTP"; fi
    fi
  else
    local p=${exit_target:-127.0.0.1:21112}
    p=${p##*:}
    if ss -ltn 2>/dev/null | awk -v p=":$p" '$4 ~ p"$" {f=1} END{exit !f}'; then
      say "${C_GR}exit service is up${C_RST} on ${exit_target:-127.0.0.1:21112}"
      say "run this option on the entry box to push a request through"
    else
      say "nothing is listening on ${exit_target:-127.0.0.1:21112}"
      say "start the real service, or a throwaway one in another shell:"
      say "  python3 -m http.server $p --bind 127.0.0.1"
    fi
  fi
}

# Units this installer does not own: a hand-made waterwall.service, waterwall2.service...
foreign_units() {
  local f
  for f in "$UNITDIR"/waterwall*.service; do
    [ -f "$f" ] || continue
    # Skip the installer's own templates so waterwall-watchdog@.service is not offered for adoption or removal.
    case "$(basename "$f")" in waterwall@*|waterwall-watchdog@*) continue ;; esac
    printf '%s
' "$(basename "$f")"
  done
}

remove_foreign() {
  local units=() u i=1 n pick s st
  while IFS= read -r u; do units+=("$u"); done < <(foreign_units)
  n=${#units[@]}
  if [ "$n" -eq 0 ]; then say "nothing to remove here."; return 0; fi
  say ""
  say "unmanaged waterwall units on this box:"
  for u in "${units[@]}"; do
    say "  $i) $u"
    i=$((i + 1))
  done
  say "  $i) back"
  pick=$(ask "Remove which unit? (number)" "$i")
  case "$pick" in ''|0*|*[!0-9]*) die "not a number: $pick" ;; esac
  if [ "$pick" -eq "$i" ]; then say "nothing removed."; return 0; fi
  if [ "$pick" -lt 1 ] || [ "$pick" -gt "$n" ]; then die "no unit $pick"; fi
  u=${units[$((pick - 1))]}
  s=$(ask "Remove $u: stop, disable, delete the unit file? (y/N)" "n")
  case "$s" in y|Y|yes|YES) ;; *) say "nothing removed."; return 0 ;; esac
  systemctl disable --now "$u" >/dev/null 2>&1 || true
  st=$(stamp)
  cp -f "$UNITDIR/$u" "$UNITDIR/$u.bak-$st" 2>/dev/null || true
  rm -f "$UNITDIR/$u"
  systemctl daemon-reload
  say "removed $u (kept as $u.bak-$st); its config directory was not touched"
}

stop_bench_sink() {   # tunnel dir
  local pid=""
  [ -f "$1/sink.pid" ] || return 0
  pid=$(cat "$1/sink.pid" 2>/dev/null || true)
  case "$pid" in ''|0*|*[!0-9]*) return 0 ;; esac
  if [ -r "/proc/$pid/cmdline" ] && grep -qaF 'bench.py' "/proc/$pid/cmdline" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
  fi
}

remove_now() {   # no prompt; the bench flow tears down with this
  local o shared_tun=0 have_unmanaged=0 st
  stop_bench_sink "$DIR"
  systemctl disable --now "waterwall-watchdog@$SLUG.timer" >/dev/null 2>&1 || true
  systemctl stop "waterwall-watchdog@$SLUG.service" >/dev/null 2>&1 || true
  rm -f "/run/waterwall/$SLUG.health" "/run/waterwall/$SLUG.bytes" "/run/waterwall/$SLUG.restart" "/run/waterwall/$SLUG.everhealthy"
  systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
  rm -rf "$UNITDIR/waterwall@$SLUG.service.d"
  if is_tun_kind && [ -n "$TUN" ]; then
    for o in $(tunnels_list); do
      [ "$o" = "$SLUG" ] && continue
      if [ "$(conf_get "$BASE/$o/install.conf" tun)" = "$TUN" ]; then
        shared_tun=1; break
      fi
    done
    [ "$shared_tun" = 1 ] || ip link delete "$TUN" >/dev/null 2>&1 || true
  fi
  # other tunnels (or unmanaged waterwall@* instances) may still use the shared template
  if [ "$(tunnels_list | grep -cvx "$SLUG" || true)" -eq 0 ]; then
    for o in "$BASE"/*/; do
      [ "${o%/}" = "$DIR" ] && continue
      if [ -f "${o}nodes.json" ]; then have_unmanaged=1; break; fi
    done
    [ "$have_unmanaged" = 1 ] || rm -f "$TEMPLATE"
    rm -f "$UNITDIR/waterwall-watchdog@.service" "$UNITDIR/waterwall-watchdog@.timer"
    rm -f /usr/local/bin/ww-watchdog
    rm -f /usr/local/bin/ww-guard
    forget_bbr
  fi
  mkdir -p "$BASE/.removed"
  st=$(stamp)
  if [ -d "$DIR" ]; then mv "$DIR" "$BASE/.removed/$SLUG-$st"; fi
  systemctl daemon-reload
  say "removed $SLUG (config kept in $BASE/.removed/$SLUG-$st)"
}

remove_tunnel() {
  local s
  s=$(ask "Remove tunnel $SLUG: stop, disable, delete its unit? (y/N)" "n")
  case "$s" in y|Y|yes|YES) ;; *) say "nothing removed."; return 0 ;; esac
  remove_now
}

# Edit a tunnel in place

json_ok() {   # 0 valid, 1 invalid, 2 no validator installed
  if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$1" >/dev/null 2>&1 && return 0 || return 1
  elif command -v jq >/dev/null 2>&1; then
    jq -e . "$1" >/dev/null 2>&1 && return 0 || return 1
  fi
  return 2
}

# Read scalar port/address fields from a tunnel's live nodes.json so layer switches
# and re-runs preserve ports edited in nodes.json or missing/stale in install.conf.
read_nodes_ports() {   # nodes.json path
  local f=${1:-}
  NP_PORT="" NP_USERS_PORT="" NP_USERS_ADDR="" NP_EXIT=""
  [ -f "$f" ] || return 0
  if command -v python3 >/dev/null 2>&1; then
    local -a _np=()
    mapfile -t _np < <(python3 - "$f" <<'PYPORTS'
import json, sys

try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        doc = json.load(fh)
except Exception:
    sys.exit(0)

nodes = [n for n in (doc.get("nodes") or []) if isinstance(n, dict) and n.get("name")]
by_name = {n["name"]: n for n in nodes}
types = {n.get("type") for n in nodes}
role = "exit" if "ReverseClient" in types else ("entry" if "ReverseServer" in types else "")

def reaches(start, target_types):
    seen, cur = set(), start
    while cur and cur not in seen and cur in by_name:
        seen.add(cur)
        n = by_name[cur]
        if n.get("type") in target_types:
            return cur
        cur = n.get("next")
    return None

def terminal_from(start, target_types):
    seen, cur = set(), start
    while cur and cur not in seen and cur in by_name:
        seen.add(cur)
        n = by_name[cur]
        if n.get("type") in target_types and (not n.get("next") or n.get("next") not in by_name):
            return cur
        cur = n.get("next")
    return None

def int_port(val):
    if isinstance(val, int) and not isinstance(val, bool) and 1 <= val <= 65535:
        return str(val)
    return ""

c_port = u_port = u_addr = e_target = ""
if role == "entry":
    c_in = None
    for n in nodes:
        if n.get("type") in ("TcpListener", "UdpListener") and reaches(n["name"], {"ReverseServer"}):
            c_in = n
            break
    if c_in is None:
        c_in = by_name.get("peers_inbound")
    if c_in:
        c_port = int_port((c_in.get("settings") or {}).get("port"))

    u_ins = [
        n for n in nodes
        if n.get("type") in ("TcpListener", "UdpListener")
        and reaches(n["name"], {"Bridge"})
        and not reaches(n["name"], {"ReverseServer"})
    ]
    if not u_ins and "users_inbound" in by_name:
        u_ins = [by_name["users_inbound"]]
    if u_ins:
        st = u_ins[0].get("settings") or {}
        u_addr = str(st.get("address") or "").strip()
        u_port = int_port(st.get("port"))
elif role == "exit":
    c_out = None
    for n in nodes:
        if n.get("type") == "ReverseClient":
            t = terminal_from(n["name"], {"TcpConnector", "UdpConnector"})
            if t:
                c_out = by_name[t]
                break
    if c_out is None:
        c_out = by_name.get("tcp_to_entry") or by_name.get("udp_out")
    if c_out:
        c_port = int_port((c_out.get("settings") or {}).get("port"))

    e_out = None
    for n in nodes:
        if n.get("type") == "Bridge":
            nxt = n.get("next")
            if nxt in by_name and by_name[nxt].get("type") in ("TcpConnector", "UdpConnector"):
                e_out = by_name[nxt]
                break
    if e_out is None:
        e_out = by_name.get("outbound_to_local_service")
    if e_out:
        st = e_out.get("settings") or {}
        ea = str(st.get("address") or "").strip()
        ep = int_port(st.get("port"))
        if ea and ep:
            e_target = f"{ea}:{ep}"

print(c_port)
print(u_port)
print(u_addr)
print(e_target)
PYPORTS
    ) || true
    NP_PORT=${_np[0]:-}; NP_PORT=${NP_PORT//$'\r'/}
    NP_USERS_PORT=${_np[1]:-}; NP_USERS_PORT=${NP_USERS_PORT//$'\r'/}
    NP_USERS_ADDR=${_np[2]:-}; NP_USERS_ADDR=${NP_USERS_ADDR//$'\r'/}
    NP_EXIT=${_np[3]:-}; NP_EXIT=${NP_EXIT//$'\r'/}
  fi
  is_port "$NP_PORT" || NP_PORT=""
  is_port "$NP_USERS_PORT" || NP_USERS_PORT=""
  is_ipv4 "$NP_USERS_ADDR" || NP_USERS_ADDR=""
  valid_hostport "$NP_EXIT" || NP_EXIT=""
}

# Read peer and local IPv4 addresses from a tunnel's live nodes.json.
read_nodes_ips() {   # nodes.json path [prefer-peer]
  local f=${1:-} pref=${2:-}
  NI_PEER="" NI_LOCAL_IP=""
  [ -f "$f" ] || return 0
  if command -v python3 >/dev/null 2>&1; then
    local -a _ni=()
    mapfile -t _ni < <(python3 - "$f" "$pref" <<'PYIPS'
import ipaddress, json, re, sys

pref = sys.argv[2] if len(sys.argv) > 2 else ""
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        doc = json.load(fh)
except Exception:
    sys.exit(0)

nodes = [n for n in (doc.get("nodes") or []) if isinstance(n, dict) and n.get("name")]
by_name = {n["name"]: n for n in nodes}
types = {n.get("type") for n in nodes}
role = "exit" if "ReverseClient" in types else ("entry" if "ReverseServer" in types else "")
if "IpManipulator" in types:
    kind = "raw"
elif types & {"PingServer", "PingClient", "Ping6Server", "Ping6Client"}:
    kind = "ping"
elif "RawSocket" in types and "IpOverrider" in types:
    kind = "raw"
elif types & {"UdpListener", "UdpConnector", "TcpOverUdpServer", "TcpOverUdpClient", "KcpServer", "KcpClient", "EnetServer", "EnetClient", "GnsServer", "GnsClient"}:
    kind = "udp"
else:
    kind = "tcp"

def first_ip(val):
    if not val:
        return ""
    s = str(val).strip()
    if "://" in s:
        m = re.search(r"://(\[[^\]]+\]|[^/:]+)", s)
        if m:
            s = m.group(1)
    s = s.split("/", 1)[0].strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    return s

def is_priv(s):
    try:
        return ipaddress.ip_address(s).is_private
    except Exception:
        return False

def reaches(start, target_types):
    seen, cur = set(), start
    while cur and cur not in seen and cur in by_name:
        seen.add(cur)
        n = by_name[cur]
        if n.get("type") in target_types:
            return cur
        cur = n.get("next")
    return None

def terminal_from(start, target_types):
    seen, cur = set(), start
    while cur and cur not in seen and cur in by_name:
        seen.add(cur)
        n = by_name[cur]
        if n.get("type") in target_types and (not n.get("next") or n.get("next") not in by_name):
            return cur
        cur = n.get("next")
    return None

tun_net = ""
for n in nodes:
    if n.get("type") == "TunDevice":
        ip = first_ip((n.get("settings") or {}).get("device-ip"))
        parts = ip.split(".")
        if len(parts) == 4:
            tun_net = ".".join(parts[:3])
        break

n_peer = n_lip = ""
if kind in ("ping", "raw"):
    if kind == "ping":
        for n in nodes:
            if n.get("type") in ("PingServer", "PingClient"):
                st = n.get("settings") or {}
                n_peer = first_ip(st.get("peer-ipv4"))
                n_lip = first_ip(st.get("local-ipv4"))
                break
    if not (n_peer and n_lip):
        for n in nodes:
            if n.get("type") == "IpOverrider":
                st = n.get("settings") or {}
                up = st.get("up") or {}
                down = st.get("down") or {}
                dn_dst = first_ip((down.get("dest-ip") or {}).get("ipv4"))
                up_dst = first_ip((up.get("dest-ip") or {}).get("ipv4"))
                if tun_net and dn_dst.startswith(tun_net + ".") and not up_dst.startswith(tun_net + "."):
                    wire = up
                elif tun_net and up_dst.startswith(tun_net + ".") and not dn_dst.startswith(tun_net + "."):
                    wire = down
                elif is_priv(dn_dst) and not is_priv(up_dst):
                    wire = up
                else:
                    wire = down
                n_peer = first_ip((wire.get("dest-ip") or {}).get("ipv4"))
                n_lip = first_ip((wire.get("source-ip") or {}).get("ipv4"))
                break
elif role == "entry":
    c_in = None
    for n in nodes:
        if n.get("type") in ("TcpListener", "UdpListener") and reaches(n["name"], {"ReverseServer"}):
            c_in = n
            break
    if c_in is None:
        c_in = by_name.get("peers_inbound")
    if c_in:
        wl = [first_ip(w) for w in ((c_in.get("settings") or {}).get("whitelist") or []) if first_ip(w)]
        if pref and pref in wl:
            n_peer = pref
        else:
            pub = [w for w in wl if not is_priv(w)]
            n_peer = pub[0] if pub else (wl[0] if wl else "")
elif role == "exit":
    c_out = None
    for n in nodes:
        if n.get("type") == "ReverseClient":
            t = terminal_from(n["name"], {"TcpConnector", "UdpConnector"})
            if t:
                c_out = by_name[t]
                break
    if c_out is None:
        c_out = by_name.get("tcp_to_entry") or by_name.get("udp_out")
    if c_out:
        n_peer = first_ip((c_out.get("settings") or {}).get("address"))

print(n_peer)
print(n_lip)
PYIPS
    ) || true
    NI_PEER=${_ni[0]:-}; NI_PEER=${NI_PEER//$'\r'/}
    NI_LOCAL_IP=${_ni[1]:-}; NI_LOCAL_IP=${NI_LOCAL_IP//$'\r'/}
  fi
  is_ip "$NI_PEER" || NI_PEER=""
  is_ip "$NI_LOCAL_IP" || NI_LOCAL_IP=""
}

# Preserve non-scalar service port configurations (multiple listeners, port ranges,
# dynamic port 0 exits, extra listener/connector settings) across nodes.json rebuilds.
preserve_nodes_ports() {   # old-nodes.json new-nodes.json role
  local old_f=${1:-} new_f=${2:-} r=${3:-}
  [ -f "$old_f" ] && [ -f "$new_f" ] || return 0
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$old_f" "$new_f" "$r" <<'PYKEEP'
import copy, json, sys

old_f, new_f, role = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(old_f, encoding="utf-8") as fh:
        old_doc = json.load(fh)
    with open(new_f, encoding="utf-8") as fh:
        new_doc = json.load(fh)
except Exception:
    sys.exit(0)

old_nodes = old_doc.get("nodes")
new_nodes = new_doc.get("nodes")
if not isinstance(old_nodes, list) or not isinstance(new_nodes, list) or not old_nodes:
    sys.exit(0)

old_by = {n["name"]: n for n in old_nodes if isinstance(n, dict) and n.get("name")}
old_types = {n.get("type") for n in old_nodes if isinstance(n, dict)}
old_role = "exit" if "ReverseClient" in old_types else ("entry" if "ReverseServer" in old_types else "")
if old_role and role and old_role != role:
    sys.exit(0)

def reaches(start, target_types):
    seen, cur = set(), start
    while cur and cur not in seen and cur in old_by:
        seen.add(cur)
        n = old_by[cur]
        if n.get("type") in target_types:
            return cur
        cur = n.get("next")
    return None

changed = False
if role == "entry":
    old_listeners = []
    for n in old_nodes:
        if not isinstance(n, dict) or n.get("type") not in ("TcpListener", "UdpListener"):
            continue
        nxt = n.get("next")
        if nxt in old_by and old_by[nxt].get("type") == "Bridge" and not reaches(n.get("name"), {"ReverseServer"}):
            old_listeners.append(copy.deepcopy(n))
    if not old_listeners and "users_inbound" in old_by:
        cand = old_by["users_inbound"]
        if cand.get("type") in ("TcpListener", "UdpListener"):
            old_listeners = [copy.deepcopy(cand)]
    uidx = next((i for i, n in enumerate(new_nodes) if isinstance(n, dict) and n.get("name") == "users_inbound"), None)
    if uidx is not None and old_listeners:
        other_names = {n.get("name") for i, n in enumerate(new_nodes) if i != uidx and isinstance(n, dict) and n.get("name")}
        cloned = []
        for li, ln in enumerate(old_listeners):
            ln["next"] = "bridge_user_side"
            nm = ln.get("name")
            if not nm or nm in other_names:
                nm = "users_inbound" if "users_inbound" not in other_names else f"users_inbound_{li + 2}"
                while nm in other_names:
                    nm = nm + "_"
                ln["name"] = nm
            other_names.add(nm)
            cloned.append(ln)
        new_nodes[uidx:uidx + 1] = cloned
        changed = True
elif role == "exit":
    old_exit = None
    for n in old_nodes:
        if not isinstance(n, dict) or n.get("type") != "Bridge":
            continue
        nxt = n.get("next")
        if nxt in old_by and old_by[nxt].get("type") in ("TcpConnector", "UdpConnector"):
            old_exit = copy.deepcopy(old_by[nxt])
            break
    if old_exit is None and "outbound_to_local_service" in old_by:
        cand = old_by["outbound_to_local_service"]
        if cand.get("type") in ("TcpConnector", "UdpConnector"):
            old_exit = copy.deepcopy(cand)
    eidx = next((i for i, n in enumerate(new_nodes) if isinstance(n, dict) and n.get("name") == "outbound_to_local_service"), None)
    if eidx is not None and old_exit is not None:
        old_exit["name"] = "outbound_to_local_service"
        old_exit.pop("next", None)
        new_nodes[eidx] = old_exit
        changed = True

if changed:
    with open(new_f, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(new_doc, fh, indent=2)
        fh.write("\n")
PYKEEP
}

# If the operator put a hostname in dest-visitor's "address" on entry, resolve it to IPv4
# and rewrite nodes.json + install.conf; also keep install.conf's sni=/cover= in sync.
sync_edited_cover() {   # nodes.json path
  local f=$1 d_name="" d_addr="" d_port="" rip="" new_sni="" conf="$DIR/install.conf"
  if command -v python3 >/dev/null 2>&1; then
    local -a _sy=()
    mapfile -t _sy < <(python3 - "$f" <<'PYSYNC'
import json, re, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        doc = json.load(fh)
except Exception:
    sys.exit(0)
nodes = doc.get("nodes") or []
by_name = {n.get("name"): n for n in nodes if isinstance(n, dict) and n.get("name")}
d_name = ""
for n in nodes:
    if isinstance(n, dict) and n.get("type") == "RealityServer":
        d_name = (n.get("settings") or {}).get("destination") or ""
        break
if not d_name or d_name not in by_name:
    d_name = "dest-visitor" if "dest-visitor" in by_name else ""
d_addr, d_port = "", ""
if d_name:
    st = by_name[d_name].get("settings") or {}
    d_addr = re.sub(r"[\r\n]", "", str(st.get("address") or ""))
    if st.get("port") is not None:
        d_port = re.sub(r"[\r\n]", "", str(st.get("port")))
new_sni = ""
for n in nodes:
    if isinstance(n, dict) and n.get("type") == "RealityClient":
        new_sni = re.sub(r"[\r\n]", "", str((n.get("settings") or {}).get("sni") or ""))
        break
print(d_name)
print(d_addr)
print(d_port)
print(new_sni)
PYSYNC
    ) || true
    d_name=${_sy[0]:-}; d_name=${d_name//$'\r'/}
    d_addr=${_sy[1]:-}; d_addr=${d_addr//$'\r'/}
    d_port=${_sy[2]:-}; d_port=${d_port//$'\r'/}
    new_sni=${_sy[3]:-}; new_sni=${new_sni//$'\r'/}
  else
    if grep -q '"name": *"dest-visitor"' "$f"; then
      d_name="dest-visitor"
      d_addr=$( { grep -A3 '"name": *"dest-visitor"' "$f" || true; } | jp '"address": *"[^"]*"' | cut -d'"' -f4)
      d_port=$(jnum "$( { grep -A3 '"name": *"dest-visitor"' "$f" || true; } | jp '"port": *[0-9]*')")
    fi
    if grep -q '"RealityClient"' "$f"; then
      new_sni=$( { grep -A4 '"RealityClient"' "$f" || true; } | jp '"sni": *"[^"]*"' | cut -d'"' -f4)
    fi
  fi

  if [ -n "$d_name" ]; then
    case "$d_port" in ''|0*|*[!0-9]*) d_port=443 ;; esac
    if [ -n "$d_addr" ] && ! is_ipv4 "$d_addr"; then
      if rip=$(lookup_ipv4 "$d_addr"); then
        if command -v python3 >/dev/null 2>&1; then
          python3 - "$f" "$d_name" "$rip" <<'PYSYNC2'
import json, sys
path, name, ip = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, encoding="utf-8") as fh:
    doc = json.load(fh)
for n in doc.get("nodes") or []:
    if isinstance(n, dict) and n.get("name") == name:
        n.setdefault("settings", {})["address"] = ip
        break
with open(path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PYSYNC2
        else
          sed -i -E "/\"name\": *\"dest-visitor\"/,/\"port\":/ s/(\"address\": *\")[^\"]*(\")/\1$rip\2/" "$f"
        fi
        cover="$rip:$d_port"
        case "$d_addr" in
          ''|-*|*[!A-Za-z0-9.-]*) ;;
          *)
            sni=$d_addr
            if [ -f "$conf" ]; then
              if grep -q '^sni=' "$conf"; then sed -i "s|^sni=.*|sni=$sni|" "$conf"; else printf 'sni=%s\n' "$sni" >> "$conf"; fi
            fi
            ;;
        esac
        if [ -f "$conf" ]; then
          if grep -q '^cover=' "$conf"; then sed -i "s|^cover=.*|cover=$cover|" "$conf"; else printf 'cover=%s\n' "$cover" >> "$conf"; fi
        fi
        say "resolved $d_name $d_addr -> $rip:$d_port (updated nodes.json and install.conf)"
        cover_check "$cover" "$sni" || true
        say "${C_YE}other end${C_RST}: set \"sni\": \"$sni\" on the exit box too (Tunnel Management -> 3)"
      else
        say "${C_YE}warning${C_RST}: could not resolve $d_addr to an IPv4 address; $d_name left as $d_addr"
      fi
    elif [ -n "$d_addr" ] && is_ipv4 "$d_addr"; then
      if [ "$d_addr:$d_port" != "$cover" ]; then
        cover="$d_addr:$d_port"
        if [ -f "$conf" ]; then
          if grep -q '^cover=' "$conf"; then sed -i "s|^cover=.*|cover=$cover|" "$conf"; else printf 'cover=%s\n' "$cover" >> "$conf"; fi
        fi
        say "updated cover=$cover in install.conf"
        [ -z "$sni" ] || cover_check "$cover" "$sni" || true
      fi
    fi
  fi

  if [ -n "$new_sni" ] && [ "$new_sni" != "$sni" ]; then
    case "$new_sni" in
      ''|-*|*[!A-Za-z0-9.-]*) say "${C_YE}warning${C_RST}: RealityClient sni '$new_sni' is not a hostname; install.conf not updated" ;;
      *)
        sni=$new_sni
        if [ -f "$conf" ]; then
          if grep -q '^sni=' "$conf"; then sed -i "s|^sni=.*|sni=$sni|" "$conf"; else printf 'sni=%s\n' "$sni" >> "$conf"; fi
        fi
        say "updated sni=$sni in install.conf"
        say "${C_YE}other end${C_RST}: update the entry box's cover to match $sni (Tunnel Management -> 3)"
        ;;
    esac
  fi
}

# Keep install.conf port/address fields aligned when the operator edits nodes.json by hand.
sync_edited_ports() {   # nodes.json path
  local f=$1 conf="$DIR/install.conf" changed=0
  [ -f "$conf" ] || return 0
  read_nodes_ports "$f"
  if [ -n "$NP_PORT" ] && [ "$NP_PORT" != "${port:-}" ]; then
    port=$NP_PORT
    conf_set "$conf" port "$port"
    changed=1
  fi
  if [ "$role" = entry ]; then
    if [ -n "$NP_USERS_PORT" ] && [ "$NP_USERS_PORT" != "${users_port:-}" ]; then
      users_port=$NP_USERS_PORT
      conf_set "$conf" users_port "$users_port"
      changed=1
    fi
    if [ -n "$NP_USERS_ADDR" ] && [ "$NP_USERS_ADDR" != "${users_addr:-127.0.0.1}" ]; then
      users_addr=$NP_USERS_ADDR
      if [ "$users_addr" = "127.0.0.1" ]; then
        sed -i '/^users_addr=/d' "$conf"
      else
        conf_set "$conf" users_addr "$users_addr"
      fi
      changed=1
    fi
  elif [ "$role" = exit ]; then
    if [ -n "$NP_EXIT" ] && [ "$NP_EXIT" != "${exit_target:-}" ]; then
      exit_target=$NP_EXIT
      conf_set "$conf" exit_target "$exit_target"
      changed=1
    fi
  fi
  [ "$changed" = 0 ] || say "updated ports in install.conf"
}

# Keep install.conf peer/local_ip aligned when the operator edits nodes.json by hand.
sync_edited_ips() {   # nodes.json path
  local f=$1 conf="$DIR/install.conf" changed=0
  [ -f "$conf" ] || return 0
  read_nodes_ips "$f" "${peer:-}"
  if [ -n "$NI_PEER" ] && [ "$NI_PEER" != "${peer:-}" ]; then
    peer=$NI_PEER
    conf_set "$conf" peer "$peer"
    changed=1
  fi
  if [ -n "$NI_LOCAL_IP" ] && [ -z "${ssrc:-}" ] && [ "$NI_LOCAL_IP" != "${local_ip:-}" ]; then
    local_ip=$NI_LOCAL_IP
    conf_set "$conf" local_ip "$local_ip"
    changed=1
  fi
  [ "$changed" = 0 ] || say "updated IPs in install.conf"
}

# Return 0 if nodes.json contains custom/hand-set nodes beyond the standard generated topology.
has_custom_nodes() {   # nodes.json
  local f=$1
  if grep -q '"reverse-secret"' "$f" 2>/dev/null; then
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$f" <<'PYCUST' || return 0
import json, sys
std = {
    "carrier-in", "carrier-out", "carrier-swap", "carrier-addr", "carrier-tun",
    "ping-server", "ping-client", "carrier-enc", "peers_inbound", "udp_server", "udp_client",
    "udp_out", "enet_server", "enet_client", "gns_server", "gns_client",
    "rtmp_server", "rtmp_client", "reality-server", "reality-client", "enc-server", "enc-client",
    "dest-visitor", "reverse_server", "reverse_client", "bridge_reverse_side",
    "bridge_user_side", "users_inbound", "outbound_to_local_service",
    "bridge_local_side", "bridge_reverse_client_side", "tcp_to_entry",
    }
try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(0)
nodes = [n for n in (doc.get("nodes") or []) if isinstance(n, dict)]
by_name = {n.get("name"): n for n in nodes if n.get("name")}
for n in nodes:
    nm = n.get("name")
    if not nm or nm in std:
        continue
    nxt = n.get("next")
    if n.get("type") in ("TcpListener", "UdpListener") and nxt in by_name and by_name[nxt].get("type") == "Bridge" and nxt != "bridge_reverse_side":
        continue
    sys.exit(1)
PYCUST
  fi
  return 1
}

change_tunnel_layers() {   # slug
  local s=$1 m a was jr=0 nodes core old_pkt
  load_tunnel "$s"
  [ -f "$DIR/install.conf" ] && [ -f "$DIR/nodes.json" ] || die "no tunnel named $s here"
  read_nodes_ports "$DIR/nodes.json"
  [ -z "$NP_PORT" ] || port=$NP_PORT
  if [ "$role" = entry ]; then
    [ -z "$NP_USERS_PORT" ] || users_port=$NP_USERS_PORT
    [ -z "$NP_USERS_ADDR" ] || users_addr=$NP_USERS_ADDR
  elif [ "$role" = exit ]; then
    [ -z "$NP_EXIT" ] || exit_target=$NP_EXIT
  fi
  is_port "$users_port" || users_port=""
  is_ipv4 "$users_addr" || users_addr=""
  valid_hostport "$exit_target" || exit_target=""
  cfg_installed=1   # nothing is installed here: the chain is written for the binary on the box
  old_pkt=${pkt_encrypt:-off}
  if [ "$reality" = on ]; then
    say "current mode: reverse-reality (cover ${sni:-?}${cover:+, $cover}, encrypt=${encrypt:-off})"
    m=$(ask "1) Change Reality cover domain  2) Switch to reverse-non-reality (Reality off)" "1")
    case "$m" in
      1|c|cover|sni) change_tunnel_cover "$s" || true; return 0 ;;
      2|off|n|no|non-reality) reality=off ;;
      *) die "not a choice: $m" ;;
    esac
  else
    say "current mode: reverse-non-reality (encrypt=${encrypt:-off}, pkt_encrypt=${pkt_encrypt:-off})"
    m=$(ask "1) Switch to reverse-reality (Reality on)  2) Keep non-Reality (change encryption)" "1")
    case "$m" in
      1|on|y|yes|reality) reality=on ;;
      2|off|keep|encrypt) reality=off ;;
      *) die "not a choice: $m" ;;
    esac
  fi

  if has_custom_nodes "$DIR/nodes.json"; then
    a=$(ask "$s has custom or hand-set nodes in nodes.json; rebuilding the chain will replace them. Continue? (y/N)" "n")
    case "$a" in y|Y|yes|YES) ;; *) say "nothing changed."; return 0 ;; esac
  fi

  if [ "$reality" = on ]; then
    prompt_new_cover "$role" "$sni" "$cover" || return 0
    sni=$NEW_SNI
    [ -z "$NEW_COV" ] || cover=$NEW_COV
    pkt_encrypt=off
    encrypt=off
    [ "$old_pkt" = on ] && { [ "${mtu:-}" = 1340 ] || [ "${mtu:-}" = 1300 ]; } && mtu=""
  else
    a=$(ask "Add an encryption layer instead (AEAD, pre-shared password)? (y/N)" "$([ "${encrypt:-off}" = on ] && echo y || echo n)")
    case "$a" in y|Y|yes|YES) encrypt=on; pkt_encrypt=off ;; *) encrypt=off ;; esac
    if [ "$encrypt" = off ] && is_tun_kind && ver_ge "$(cfg_version)" 1.5.3; then
      a=$(ask "Encrypt the carrier packets (pkt_encrypt, XChaCha20-Poly1305)? (y/N)" "$([ "${pkt_encrypt:-off}" = on ] && echo y || echo n)")
      case "$a" in
        y|Y|yes|YES)
          pkt_encrypt=on
          if [ "$old_pkt" != on ] && [ -n "${mtu:-}" ]; then
            case "$mtu" in ''|0*|*[!0-9]*) ;; *) mtu=$((mtu - 40)); [ "$mtu" -ge 576 ] || mtu=576 ;; esac
          elif [ -z "${mtu:-}" ]; then
            mtu=$(default_mtu)
          fi
          ;;
        *) pkt_encrypt=off ;;
      esac
    else
      pkt_encrypt=off
    fi
    [ "$old_pkt" = on ] && [ "$pkt_encrypt" = off ] && { [ "${mtu:-}" = 1340 ] || [ "${mtu:-}" = 1300 ]; } && mtu=""
    if [ "$encrypt" = off ] && [ "${pkt_encrypt:-off}" != on ]; then
      say "    No Reality and no encryption: the tunnel carries plaintext."
    fi
  fi

  if [ "$reality" = on ] || [ "$encrypt" = on ] || [ "${pkt_encrypt:-off}" = on ]; then
    if [ -z "$pass" ]; then
      pass=$(ask "Secret (Enter = generate one)" "")
      [ -n "$pass" ] || pass=$(gen_secret)
    fi
    case "$pass" in *[!A-Za-z0-9]*) die "secret must be letters and digits only, so it survives copy-paste" ;; esac
    [ "${#pass}" -le 32 ] || die "secret must be 32 characters or fewer"
  fi

  MTU=${mtu:-$(default_mtu)}
  WW_WORKERS=${workers:-0}
  case "$WW_WORKERS" in ''|0?*|*[!0-9]*) WW_WORKERS=0 ;; esac
  [ "$WW_WORKERS" -gt 0 ] || WW_WORKERS=$(nproc 2>/dev/null || echo 1)
  case "$WW_WORKERS" in ''|0*|*[!0-9]*) WW_WORKERS=1 ;; esac
  [ "$WW_WORKERS" -le 64 ] || WW_WORKERS=64
  MIN_UNUSED=$((64 / WW_WORKERS)); [ "$MIN_UNUSED" -ge 1 ] || MIN_UNUSED=1
  if [ "$WW_WORKERS" -gt 1 ]; then MQ=true; else MQ=false; fi
  [ -n "$users_addr" ] || users_addr=127.0.0.1
  [ -n "$users_port" ] || users_port=21112
  [ -n "$exit_target" ] || exit_target="127.0.0.1:$users_port"
  [ -n "$sni" ]   || sni=${WW_SNI:-}
  [ -n "$cover" ] || cover=${WW_COVER:-}
  [ "$reality" != on ] || [ -n "$sni" ] || die "this tunnel has no SNI recorded; pass --sni NAME"
  if [ -z "$cover" ] && [ -n "$sni" ]; then
    if [ "$role" = entry ] && [ "$reality" = on ]; then
      cover="$(resolve_domain_ip "$sni"):443"
    else
      local rip=""
      rip=$(lookup_ipv4 "$sni" || true)
      [ -z "$rip" ] || cover="$rip:443"
    fi
  fi
  installed_ww_version=${ww_version:-$WW_VERSION}

  if [ "$role" = entry ]; then nodes=$(entry_nodes); else nodes=$(exit_nodes); fi
  core_tune_set
  core=$(core_json)
  was=$(systemctl is-active "$UNIT" 2>/dev/null) || was=""
  cp -p "$DIR/nodes.json" "$DIR/nodes.json.bak-pre-layers"
  cp -p "$DIR/core.json" "$DIR/core.json.bak-pre-layers" 2>/dev/null || true
  cp -p "$DIR/install.conf" "$DIR/install.conf.bak-pre-layers"
  printf '%s\n' "$nodes" > "$DIR/nodes.json"
  preserve_nodes_ports "$DIR/nodes.json.bak-pre-layers" "$DIR/nodes.json" "$role"
  printf '%s\n' "$core" > "$DIR/core.json"
  json_ok "$DIR/nodes.json" && jr=0 || jr=$?
  if [ "$jr" = 1 ]; then
    cp -f "$DIR/nodes.json.bak-pre-layers" "$DIR/nodes.json"
    [ ! -f "$DIR/core.json.bak-pre-layers" ] || cp -f "$DIR/core.json.bak-pre-layers" "$DIR/core.json"
    die "$s: generated invalid JSON; restored previous config"
  fi
  write_state
  if [ "$was" != active ]; then
    say "$s: updated layers (reality=$reality, encrypt=$encrypt, pkt_encrypt=${pkt_encrypt:-off}); applies when the tunnel starts"
  elif systemctl restart "$UNIT" && unit_stable "$UNIT"; then
    say "$s: ${C_GR}updated layers (reality=$reality, encrypt=$encrypt, pkt_encrypt=${pkt_encrypt:-off}), restarted${C_RST}"
  else
    cp -f "$DIR/nodes.json.bak-pre-layers" "$DIR/nodes.json"
    [ ! -f "$DIR/core.json.bak-pre-layers" ] || cp -f "$DIR/core.json.bak-pre-layers" "$DIR/core.json"
    cp -f "$DIR/install.conf.bak-pre-layers" "$DIR/install.conf"
    restart_restored "$UNIT"
    die "$s did not come back with the new layers; restored previous config"
  fi
  layer_pairing
}

# Update peer/local (and raw spoof) IPv4 addresses on an existing tunnel in place, preserving
# carrier, ports, layers, TUN subnet and custom nodes; restarts only when nodes.json changes.
apply_ips() {   # slug new-peer new-lip [new-ssrc] [new-sdst]
  local s=$1 np=${2:-} nl=${3:-} ns=${4:-} nd=${5:-}
  local was_dry=${dry:-0} cur_peer="" cur_lip="" cur_ssrc="" cur_sdst=""
  local eff_peer="" eff_lip="" eff_ssrc="" eff_sdst=""
  local needs_nodes=0 conf_changed=0 jr=0 was="" nodes_patched="unchanged"
  np=$(strip_ip_brackets "$np")
  nl=$(strip_ip_brackets "$nl")
  [ -z "$np" ] || is_ip "$np" || die "peer must be an IPv4 or IPv6 address: $np"
  [ -z "$nl" ] || is_ip "$nl" || die "--local-ip must be an IPv4 or IPv6 address: $nl"
  [ -z "$ns" ] || is_ipv4 "$ns" || die "spoof source must be an IPv4 address: $ns"
  [ -z "$nd" ] || is_ipv4 "$nd" || die "spoof destination must be an IPv4 address: $nd"

  [ -f "$BASE/$s/install.conf" ] && [ -f "$BASE/$s/nodes.json" ] || die "no tunnel named $s here (have: $(tunnels_list | tr '\n' ' '))"
  load_tunnel "$s"
  dry=$was_dry
  if is_tun_kind; then
    [ -z "$np" ] || is_ipv4 "$np" || die "$kind carrier requires an IPv4 peer: $np"
    [ -z "$nl" ] || is_ipv4 "$nl" || die "$kind carrier requires an IPv4 --local-ip: $nl"
  fi
  if { [ -n "$ns" ] || [ -n "$nd" ]; } && ! is_raw; then
    die "$kind carrier cannot forge addresses"
  fi

  read_nodes_ips "$DIR/nodes.json" "${peer:-}"
  cur_peer=${NI_PEER:-${peer:-}}
  if [ -z "$ssrc" ] && [ -n "$NI_LOCAL_IP" ]; then
    cur_lip=$NI_LOCAL_IP
  else
    cur_lip=${local_ip:-}
  fi
  cur_ssrc=${ssrc:-}
  cur_sdst=${sdst:-}

  eff_peer=${np:-$cur_peer}
  eff_lip=${nl:-$cur_lip}
  eff_ssrc=${ns:-$cur_ssrc}
  eff_sdst=${nd:-$cur_sdst}
  if ! is_tun_kind && [ -n "$eff_peer" ] && [ -n "$eff_lip" ]; then
    { is_ipv6 "$eff_peer" && is_ipv6 "$eff_lip"; } || { is_ipv4 "$eff_peer" && is_ipv4 "$eff_lip"; } || \
      die "peer ($eff_peer) and local IP ($eff_lip) must use the same IP family (pass --local-ip too)"
  fi

  if [ -n "$eff_peer" ] && [ "$eff_peer" != "$cur_peer" ]; then needs_nodes=1; fi
  if is_ping_kind && [ -n "$eff_lip" ] && [ "$eff_lip" != "$cur_lip" ]; then needs_nodes=1; fi
  if is_raw; then
    if { [ -n "$eff_lip" ] && [ "$eff_lip" != "$cur_lip" ] && [ -z "$eff_ssrc" ]; } \
       || [ "$eff_ssrc" != "$cur_ssrc" ] || [ "$eff_sdst" != "$cur_sdst" ]; then
      needs_nodes=1
    fi
  fi

  if [ "$eff_peer" != "${peer:-}" ] || [ "$eff_lip" != "${local_ip:-}" ] \
     || [ "$eff_ssrc" != "${ssrc:-}" ] || [ "$eff_sdst" != "${sdst:-}" ]; then
    conf_changed=1
  fi

  if [ "$needs_nodes" = 0 ] && [ "$conf_changed" = 0 ]; then
    say "$s already uses those IPs (peer=${eff_peer:-none}, local=${eff_lip:-none})"
    return 0
  fi

  if [ "$dry" = 1 ]; then
    say "would update $s ($role, $kind):"
    say "  peer    : ${peer:-none} -> ${eff_peer:-none}"
    say "  local_ip: ${local_ip:-none} -> ${eff_lip:-none}"
    if is_raw && { [ -n "$eff_ssrc" ] || [ -n "$eff_sdst" ]; }; then
      say "  spoof   : source ${eff_ssrc:-none}   peer-source ${eff_sdst:-none}"
    fi
    if [ "$needs_nodes" = 1 ]; then
      say "  action  : patch nodes.json + install.conf and restart if active"
    else
      say "  action  : update install.conf only (nodes.json unchanged; no restart)"
    fi
    return 0
  fi

  if [ "$needs_nodes" = 1 ]; then
    command -v python3 >/dev/null 2>&1 || die "python3 is required to patch IPs in nodes.json safely; use Tunnel Management -> 3 -> 1 to edit by hand"
  fi

  cp -p "$DIR/nodes.json" "$DIR/nodes.json.bak-pre-ip"
  cp -p "$DIR/install.conf" "$DIR/install.conf.bak-pre-ip"

  if [ "$needs_nodes" = 1 ]; then
    nodes_patched=$(python3 - "$DIR/nodes.json" "$role" "$kind" "$cur_peer" "${peer:-}" "$eff_peer" "$eff_lip" "$eff_ssrc" "$eff_sdst" "$cur_sdst" <<'PYSETIP'
import ipaddress, json, re, sys

path, role, kind, old_peer, conf_peer, new_peer, new_lip, new_ssrc, new_sdst, old_sdst = sys.argv[1:11]
with open(path, encoding="utf-8") as fh:
    doc = json.load(fh)

nodes = doc.get("nodes") or []
by_name = {n.get("name"): n for n in nodes if isinstance(n, dict) and n.get("name")}

def first_ip(val):
    if not val:
        return ""
    s = str(val).strip()
    if "://" in s:
        m = re.search(r"://(\[[^\]]+\]|[^/:]+)", s)
        if m:
            s = m.group(1)
    s = s.split("/", 1)[0].strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    return s

def is_priv(s):
    try:
        return ipaddress.ip_address(s).is_private
    except Exception:
        return False

def reaches(start, target_types):
    seen, cur = set(), start
    while cur and cur not in seen and cur in by_name:
        seen.add(cur)
        n = by_name[cur]
        if n.get("type") in target_types:
            return cur
        cur = n.get("next")
    return None

def terminal_from(start, target_types):
    seen, cur = set(), start
    while cur and cur not in seen and cur in by_name:
        seen.add(cur)
        n = by_name[cur]
        if n.get("type") in target_types and (not n.get("next") or n.get("next") not in by_name):
            return cur
        cur = n.get("next")
    return None

tun_net = ""
for n in nodes:
    if isinstance(n, dict) and n.get("type") == "TunDevice":
        ip = first_ip((n.get("settings") or {}).get("device-ip"))
        parts = ip.split(".")
        if len(parts) == 4:
            tun_net = ".".join(parts[:3])
        break

changed = False

def patch_rawsocket(st, eff_cap, old_cands):
    global changed
    if not eff_cap:
        return
    if "capture-ip" in st and st.get("capture-ip") != eff_cap:
        st["capture-ip"] = eff_cap
        changed = True
    elif isinstance(st.get("capture-ips"), list):
        cips = st["capture-ips"]
        matched = [i for i, x in enumerate(cips) if first_ip(x) in old_cands]
        if matched:
            for i in matched:
                if cips[i] != eff_cap:
                    cips[i] = eff_cap
                    changed = True
        elif len(cips) == 1 and cips[0] != eff_cap:
            cips[0] = eff_cap
            changed = True

def patch_overrider(st, eff_src, dst_ip):
    global changed
    up = st.setdefault("up", {})
    down = st.setdefault("down", {})
    dn_dst = first_ip((down.get("dest-ip") or {}).get("ipv4"))
    up_dst = first_ip((up.get("dest-ip") or {}).get("ipv4"))
    if tun_net and dn_dst.startswith(tun_net + ".") and not up_dst.startswith(tun_net + "."):
        wire = up
    elif tun_net and up_dst.startswith(tun_net + ".") and not dn_dst.startswith(tun_net + "."):
        wire = down
    elif is_priv(dn_dst) and not is_priv(up_dst):
        wire = up
    else:
        wire = down
    if dst_ip:
        d_obj = wire.setdefault("dest-ip", {})
        if d_obj.get("ipv4") != dst_ip:
            d_obj["ipv4"] = dst_ip
            changed = True
    if eff_src:
        s_obj = wire.setdefault("source-ip", {})
        if s_obj.get("ipv4") != eff_src:
            s_obj["ipv4"] = eff_src
            changed = True

if kind in ("tcp", "udp", "enet", "gns", "rtmp") and role == "entry" and new_peer:
    c_in = None
    for n in nodes:
        if isinstance(n, dict) and n.get("type") in ("TcpListener", "UdpListener") and reaches(n.get("name"), {"ReverseServer"}):
            c_in = n
            break
    if c_in is None:
        c_in = by_name.get("peers_inbound")
    if c_in:
        st = c_in.setdefault("settings", {})
        is_v6 = ":" in new_peer
        want_cidr = f"{new_peer}/128" if is_v6 else f"{new_peer}/32"
        want_bind = "::" if is_v6 else "0.0.0.0"
        if st.get("address") in (None, "0.0.0.0", "::") and st.get("address") != want_bind:
            st["address"] = want_bind
            changed = True
        wl = st.get("whitelist")
        if isinstance(wl, list) and wl:
            targets = {x for x in (old_peer, conf_peer) if x}
            matched = [i for i, w in enumerate(wl) if first_ip(w) in targets]
            if matched:
                for i in matched:
                    if wl[i] != want_cidr:
                        wl[i] = want_cidr
                        changed = True
            elif len(wl) == 1 and wl[0] != want_cidr:
                wl[0] = want_cidr
                changed = True
elif kind in ("tcp", "udp", "enet", "gns", "rtmp") and role == "exit" and new_peer:
    c_out = None
    for n in nodes:
        if isinstance(n, dict) and n.get("type") == "ReverseClient":
            t = terminal_from(n.get("name"), {"TcpConnector", "UdpConnector"})
            if t:
                c_out = by_name[t]
                break
    if c_out is None:
        c_out = by_name.get("tcp_to_entry") or by_name.get("udp_out")
    if c_out:
        st = c_out.setdefault("settings", {})
        if st.get("address") != new_peer:
            st["address"] = new_peer
            changed = True
    if kind == "rtmp":
        host_fmt = f"[{new_peer}]" if ":" in new_peer else new_peer
        for n in nodes:
            if isinstance(n, dict) and n.get("type") == "RtmpClient":
                st = n.setdefault("settings", {})
                url = st.get("tc-url")
                if isinstance(url, str) and "://" in url:
                    new_url = re.sub(r"^(rtmps?://)(?:\[[^\]]+\]|[^/:]+)", rf"\g<1>{host_fmt}", url)
                    if new_url != url:
                        st["tc-url"] = new_url
                        changed = True
elif kind in ("ping", "ping6", "ping6-6in4"):
    old_cands = {x for x in (old_peer, conf_peer) if x}
    for n in nodes:
        if not isinstance(n, dict):
            continue
        st = n.setdefault("settings", {})
        if n.get("type") == "RawSocket":
            patch_rawsocket(st, new_peer, old_cands)
        elif n.get("type") == "IpOverrider":
            patch_overrider(st, new_lip, new_peer)
        elif n.get("type") in ("PingServer", "PingClient"):
            if new_peer and "peer-ipv4" in st and st.get("peer-ipv4") != new_peer:
                st["peer-ipv4"] = new_peer
                changed = True
            if new_lip and "local-ipv4" in st and st.get("local-ipv4") != new_lip:
                st["local-ipv4"] = new_lip
                changed = True
elif kind == "raw":
    eff_cap = new_sdst or new_peer
    eff_src = new_ssrc or new_lip
    old_cands = {x for x in (old_sdst, old_peer, conf_peer) if x}
    for n in nodes:
        if not isinstance(n, dict):
            continue
        st = n.setdefault("settings", {})
        if n.get("type") == "RawSocket":
            patch_rawsocket(st, eff_cap, old_cands)
        elif n.get("type") == "IpOverrider":
            patch_overrider(st, eff_src, new_peer)

if changed:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    print("changed")
else:
    print("unchanged")
PYSETIP
    ) || jr=$?
    nodes_patched=${nodes_patched//$'\r'/}
    if [ "$jr" != 0 ]; then
      cp -f "$DIR/nodes.json.bak-pre-ip" "$DIR/nodes.json"
      die "$s: failed to patch nodes.json; restored previous config"
    fi
    json_ok "$DIR/nodes.json" && jr=0 || jr=$?
    if [ "$jr" = 1 ]; then
      cp -f "$DIR/nodes.json.bak-pre-ip" "$DIR/nodes.json"
      die "$s: generated invalid JSON; restored previous config"
    fi
  fi

  if [ "$eff_peer" != "${peer:-}" ]; then conf_set "$DIR/install.conf" peer "$eff_peer"; fi
  if [ "$eff_lip" != "${local_ip:-}" ]; then conf_set "$DIR/install.conf" local_ip "$eff_lip"; fi
  if [ "$eff_ssrc" != "${ssrc:-}" ]; then conf_set "$DIR/install.conf" ssrc "$eff_ssrc"; fi
  if [ "$eff_sdst" != "${sdst:-}" ]; then conf_set "$DIR/install.conf" sdst "$eff_sdst"; fi
  peer=$eff_peer
  local_ip=$eff_lip
  ssrc=$eff_ssrc
  sdst=$eff_sdst

  if [ "$nodes_patched" = changed ]; then
    was=$(systemctl is-active "$UNIT" 2>/dev/null) || was=""
    if [ "$was" != active ]; then
      say "$s: updated IPs (peer=${peer:-none}, local=${local_ip:-none}); applies when the tunnel starts"
    elif systemctl restart "$UNIT" && unit_stable "$UNIT"; then
      say "$s: ${C_GR:-}updated IPs (peer=${peer:-none}, local=${local_ip:-none}), restarted${C_RST:-}"
    else
      cp -f "$DIR/nodes.json.bak-pre-ip" "$DIR/nodes.json"
      cp -f "$DIR/install.conf.bak-pre-ip" "$DIR/install.conf"
      restart_restored "$UNIT"
      die "$s did not come back with the new IPs; restored previous config"
    fi
  else
    say "$s: updated install.conf (nodes.json unchanged; no restart needed)"
  fi

  ip_pairing "$cur_peer" "$eff_peer" "$cur_lip" "$eff_lip" "$cur_ssrc" "$eff_ssrc" "$cur_sdst" "$eff_sdst"
}

# Interactive prompt flow to update peer and/or local server IPs for tunnel $1.
change_tunnel_ips() {   # slug
  local s=$1 cur_peer="" cur_lip="" det_ip="" lip_def="" peer_label="Exit IP"
  local new_peer="" new_lip="" new_ssrc="" new_sdst=""
  load_tunnel "$s"
  [ -f "$DIR/install.conf" ] && [ -f "$DIR/nodes.json" ] || die "no tunnel named $s here"
  read_nodes_ips "$DIR/nodes.json" "${peer:-}"
  cur_peer=${NI_PEER:-${peer:-}}
  if [ -z "$ssrc" ] && [ -n "$NI_LOCAL_IP" ]; then
    cur_lip=$NI_LOCAL_IP
  else
    cur_lip=${local_ip:-}
  fi
  det_ip=$(peer="${cur_peer:-}" detect_peer_local_ip || true)
  [ "$role" = exit ] && peer_label="Entry IP"

  say ""
  say "current peer: ${cur_peer:-none}   local IP: ${cur_lip:-none}${det_ip:+ (detected on host: $det_ip)}"
  if is_raw && { [ -n "$ssrc" ] || [ -n "$sdst" ]; }; then
    say "current spoof: source ${ssrc:-none}   peer-source ${sdst:-none}"
  fi

  new_peer=$(ask "New $peer_label (Enter = keep ${cur_peer:-none})" "${cur_peer:-}")
  new_peer=$(strip_ip_brackets "$new_peer")
  if is_tun_kind; then
    [ -z "$new_peer" ] || is_ipv4 "$new_peer" || die "peer must be an IPv4 address: $new_peer"
  else
    [ -z "$new_peer" ] || is_ip "$new_peer" || die "peer must be an IPv4 or IPv6 address: $new_peer"
  fi
  local eff_p=${new_peer:-$cur_peer}
  if [ -n "$eff_p" ] && { { is_ipv6 "$eff_p" && ! is_ipv6 "${cur_peer:-}"; } || { is_ipv4 "$eff_p" && ! is_ipv4 "${cur_peer:-}"; }; }; then
    det_ip=$(peer="$eff_p" detect_peer_local_ip || true)
  fi

  lip_def=${cur_lip:-}
  if [ -n "$det_ip" ] && [ "$det_ip" != "$cur_lip" ]; then lip_def=$det_ip; fi
  if [ -n "$eff_p" ] && [ -n "$lip_def" ] && { { is_ipv6 "$eff_p" && ! is_ipv6 "$lip_def"; } || { is_ipv4 "$eff_p" && ! is_ipv4 "$lip_def"; }; }; then
    lip_def=$det_ip
  fi
  new_lip=$(ask "New local IP for this box (Enter = ${lip_def:-none})" "$lip_def")
  new_lip=$(strip_ip_brackets "$new_lip")
  if [ -n "$new_lip" ]; then
    if is_tun_kind || [ -z "$eff_p" ] || is_ipv4 "$eff_p"; then
      is_ipv4 "$new_lip" || die "--local-ip must be an IPv4 address: $new_lip"
    else
      is_ipv6 "$new_lip" || die "--local-ip must be an IPv6 address: $new_lip"
    fi
  fi

  if is_raw && { [ -n "$ssrc" ] || [ -n "$sdst" ]; }; then
    new_ssrc=$(ask "New spoof source IP (Enter = keep ${ssrc:-none})" "${ssrc:-}")
    [ -z "$new_ssrc" ] || is_ipv4 "$new_ssrc" || die "spoof source must be an IPv4 address: $new_ssrc"
    new_sdst=$(ask "New spoof destination IP (Enter = keep ${sdst:-none})" "${sdst:-}")
    [ -z "$new_sdst" ] || is_ipv4 "$new_sdst" || die "spoof destination must be an IPv4 address: $new_sdst"
  fi

  apply_ips "$s" "$new_peer" "$new_lip" "$new_ssrc" "$new_sdst"
}

# Interactive prompt flow to switch a managed tunnel's carrier in place, preserving
# ports and compatible encryption layers, with full backup/rollback (including tun.conf).
change_tunnel_carrier() {   # slug
  local s=$1 m a was jr=0 nodes core
  local old_kind old_proto old_ssrc old_sdst old_opaque old_pkt old_net
  local layers_changed=0 had_dropin=0 old_dropin="" new_dropin="" dropin_changed=0
  local dd b_nodes b_core b_conf
  load_tunnel "$s"
  [ -f "$DIR/install.conf" ] && [ -f "$DIR/nodes.json" ] || die "no tunnel named $s here"
  read_nodes_ports "$DIR/nodes.json"
  [ -z "$NP_PORT" ] || port=$NP_PORT
  if [ "$role" = entry ]; then
    [ -z "$NP_USERS_PORT" ] || users_port=$NP_USERS_PORT
    [ -z "$NP_USERS_ADDR" ] || users_addr=$NP_USERS_ADDR
  elif [ "$role" = exit ]; then
    [ -z "$NP_EXIT" ] || exit_target=$NP_EXIT
  fi
  is_port "$port" || port=$(random_port)
  is_port "$users_port" || users_port=""
  is_ipv4 "$users_addr" || users_addr=""
  valid_hostport "$exit_target" || exit_target=""

  old_kind=${kind:-tcp}
  old_proto=${proto:-}
  old_ssrc=${ssrc:-}
  old_sdst=${sdst:-}
  old_opaque=${opaque:-}
  old_pkt=${pkt_encrypt:-off}
  old_net=${NET:-}
  cfg_installed=1

  say ""
  say "current carrier: $(carrier_slug)${old_ssrc:+ (spoof-src=$old_ssrc)}${old_sdst:+ (spoof-dst=$old_sdst)}"
  carrier_spec=""
  ask_carrier
  resolve_carrier
  case "$kind" in
    enet|gns|rtmp|ping6|ping6-6in4)
      ver_ge "$(cfg_version)" 1.6.0 || die "--carrier $kind needs WaterWall 1.6.0 or newer" ;;
  esac
  if is_tun_kind && is_ipv6 "${peer:-}"; then
    die "$kind requires an IPv4 peer (current peer is IPv6: $peer; update IPs via Edit -> 4 first)"
  fi

  if is_raw; then
    opaque=""
    if [ -z "$local_ip" ]; then
      local_ip=$(detect_local_ip || true)
      local_ip=$(ask "This box's public IP" "$local_ip")
    fi
    if [ -n "$local_ip" ]; then
      is_ipv4 "$local_ip" || die "this box's public IP is not an IPv4 address: $local_ip"
    fi
    a=$(ask "Enable IP address spoofing? (y/N)" "$([ -n "$old_ssrc$old_sdst" ] && echo y || echo n)")
    case "$a" in
      y|Y|yes|YES)
        ssrc=$(ask "Spoof source IP (blank = real IP)" "$old_ssrc")
        [ -z "$ssrc" ] || is_ipv4 "$ssrc" || die "spoof source is not an IPv4 address: $ssrc"
        sdst=$(ask "Spoof destination IP (blank = peer real IP)" "$old_sdst")
        [ -z "$sdst" ] || is_ipv4 "$sdst" || die "spoof destination is not an IPv4 address: $sdst"
        ;;
      *)
        ssrc=""; sdst=""
        ;;
    esac
    if needs_local_ip && [ -z "$local_ip" ]; then
      die "cannot detect this box's public IP; set local_ip first"
    fi
    if [ "$proto" = 1 ] && is_port "$port"; then
      case $((port / 256)) in
        0|3|5|8|11) say "${C_YE}warning${C_RST}: carrier port $port reads as ICMP type $((port / 256)) on the wire; a path that polices ICMP can corrupt it. Pick another port (for example 4415)." ;;
      esac
    fi
  elif is_ping_kind; then
    ssrc=""; sdst=""
    if [ "$old_kind" != "$kind" ]; then opaque=""; fi
    if [ -z "$local_ip" ]; then
      local_ip=$(detect_local_ip || true)
      local_ip=$(ask "This box's public IP" "$local_ip")
    fi
    [ -n "$local_ip" ] || die "cannot detect this box's public IP; set local_ip first"
    is_ipv4 "$local_ip" || die "this box's public IP is not an IPv4 address: $local_ip"
  else
    ssrc=""; sdst=""; opaque=""
    if [ "$old_pkt" = on ]; then
      say "${C_YE}note${C_RST}: pkt_encrypt only works on raw and ping carriers; $kind cannot use it."
      m=$(ask "Encryption on $kind: 1) Reality on  2) AEAD encrypt on  3) Plaintext (no encryption)" "1")
      case "$m" in
        1|reality)
          reality=on; encrypt=off; pkt_encrypt=off
          prompt_new_cover "$role" "$sni" "$cover" || return 0
          sni=$NEW_SNI
          [ -z "$NEW_COV" ] || cover=$NEW_COV
          ;;
        2|encrypt|aead)
          reality=off; encrypt=on; pkt_encrypt=off
          ;;
        3|plain|none|off)
          reality=off; encrypt=off; pkt_encrypt=off
          ;;
        *) die "not a choice: $m" ;;
      esac
      layers_changed=1
      { [ "${mtu:-}" = 1340 ] || [ "${mtu:-}" = 1300 ]; } && mtu=""
      if [ "$reality" = on ] || [ "$encrypt" = on ]; then
        if [ -z "$pass" ]; then
          pass=$(ask "Secret (Enter = generate one)" "")
          [ -n "$pass" ] || pass=$(gen_secret)
        fi
        case "$pass" in *[!A-Za-z0-9]*) die "secret must be letters and digits only, so it survives copy-paste" ;; esac
        [ "${#pass}" -le 32 ] || die "secret must be 32 characters or fewer"
      fi
    fi
  fi
  if [ "$old_kind" = ping6-6in4 ] && [ "$kind" != ping6-6in4 ] && { [ "${mtu:-}" = 1340 ] || [ "${mtu:-}" = 1300 ]; }; then
    mtu=""
  fi

  if [ "$kind" = "$old_kind" ] && [ "${proto:-}" = "$old_proto" ] && [ "${ssrc:-}" = "$old_ssrc" ] \
     && [ "${sdst:-}" = "$old_sdst" ] && [ "${opaque:-}" = "$old_opaque" ] && [ "$layers_changed" = 0 ]; then
    say "$s: carrier unchanged ($(carrier_slug)); nothing to do."
    return 0
  fi

  if has_custom_nodes "$DIR/nodes.json"; then
    a=$(ask "$s has custom or hand-set nodes in nodes.json; changing carrier will rebuild the chain and replace them. Continue? (y/N)" "n")
    case "$a" in y|Y|yes|YES) ;; *) say "nothing changed."; return 0 ;; esac
  fi

  if is_tun_kind; then
    check_raw_prereqs
    [ -n "$INDEX" ] || INDEX=$(next_index)
    [ -n "$TUN" ] || TUN=wwesp$INDEX
    if is_ping_kind; then
      NET=$(ping_net)
    elif [ "$old_kind" = raw ] && [ -n "$old_net" ]; then
      NET=$old_net
    else
      NET=$(find_free_tun_subnet)
    fi
    if tunnel_uses_net "$NET" "$SLUG"; then
      die "TUN subnet $NET.0/24 is already used by another tunnel here"
    fi
    if live_tun_conflict; then
      die "$TUN / $NET.0/24 is not available on this box"
    fi
  else
    INDEX=""; TUN=""; NET=""
    if [ "$role" = entry ] && tunnel_uses_port "$port" "$SLUG"; then
      die "carrier port $port is used by another tunnel here"
    fi
  fi

  MTU=${mtu:-$(default_mtu)}
  WW_WORKERS=${workers:-0}
  case "$WW_WORKERS" in ''|0?*|*[!0-9]*) WW_WORKERS=0 ;; esac
  [ "$WW_WORKERS" -gt 0 ] || WW_WORKERS=$(nproc 2>/dev/null || echo 1)
  case "$WW_WORKERS" in ''|0*|*[!0-9]*) WW_WORKERS=1 ;; esac
  [ "$WW_WORKERS" -le 64 ] || WW_WORKERS=64
  MIN_UNUSED=$((64 / WW_WORKERS)); [ "$MIN_UNUSED" -ge 1 ] || MIN_UNUSED=1
  if [ "$WW_WORKERS" -gt 1 ]; then MQ=true; else MQ=false; fi
  [ -n "$users_addr" ] || users_addr=127.0.0.1
  [ -n "$users_port" ] || users_port=21112
  [ -n "$exit_target" ] || exit_target="127.0.0.1:$users_port"
  [ -n "$sni" ]   || sni=${WW_SNI:-}
  [ -n "$cover" ] || cover=${WW_COVER:-}
  [ "$reality" != on ] || [ -n "$sni" ] || die "this tunnel has no SNI recorded; pass --sni NAME"
  if [ -z "$cover" ] && [ -n "$sni" ]; then
    if [ "$role" = entry ] && [ "$reality" = on ]; then
      cover="$(resolve_domain_ip "$sni"):443"
    else
      local rip=""
      rip=$(lookup_ipv4 "$sni" || true)
      [ -z "$rip" ] || cover="$rip:443"
    fi
  fi
  installed_ww_version=${ww_version:-$WW_VERSION}

  if [ "$role" = entry ]; then nodes=$(entry_nodes); else nodes=$(exit_nodes); fi
  core_tune_set
  core=$(core_json)
  was=$(systemctl is-active "$UNIT" 2>/dev/null) || was=""
  dd="$UNITDIR/waterwall@$SLUG.service.d"
  if [ -f "$dd/tun.conf" ]; then
    had_dropin=1
    old_dropin=$(cat "$dd/tun.conf")
  fi

  b_nodes="$DIR/nodes.json.bak-pre-carrier"
  b_conf="$DIR/install.conf.bak-pre-carrier"
  b_core=""
  cp -p "$DIR/nodes.json" "$b_nodes"
  if [ -f "$DIR/core.json" ]; then
    b_core="$DIR/core.json.bak-pre-carrier"
    cp -p "$DIR/core.json" "$b_core"
  fi
  cp -p "$DIR/install.conf" "$b_conf"

  printf '%s\n' "$nodes" > "$DIR/nodes.json"
  preserve_nodes_ports "$b_nodes" "$DIR/nodes.json" "$role"
  printf '%s\n' "$core" > "$DIR/core.json"
  json_ok "$DIR/nodes.json" && jr=0 || jr=$?
  if [ "$jr" = 1 ]; then
    restore_run "$b_nodes" "$b_core" "$b_conf" "$had_dropin" "$old_dropin"
    die "$s: generated invalid JSON; restored previous config"
  fi

  if is_tun_kind; then
    new_dropin=$(dropin_file)
    if [ "$had_dropin" != 1 ] || [ "$new_dropin" != "$old_dropin" ]; then
      dropin_changed=1
      mkdir -p "$dd"
      chmod 755 "$dd"
      printf '%s\n' "$new_dropin" > "$dd/tun.conf"
      chmod 644 "$dd/tun.conf"
    fi
  elif [ "$had_dropin" = 1 ]; then
    dropin_changed=1
    rm -f "$dd/tun.conf"
    rmdir "$dd" 2>/dev/null || true
  fi

  write_state
  if [ "$dropin_changed" = 1 ]; then
    systemctl daemon-reload 2>/dev/null || true
  fi

  if [ "$was" != active ]; then
    say "$s: updated carrier to $(carrier_slug); applies when the tunnel starts"
  elif systemctl restart "$UNIT" && unit_stable "$UNIT"; then
    say "$s: ${C_GR}updated carrier to $(carrier_slug), restarted${C_RST}"
  else
    restore_run "$b_nodes" "$b_core" "$b_conf" "$had_dropin" "$old_dropin"
    if [ "$dropin_changed" = 1 ]; then systemctl daemon-reload 2>/dev/null || true; fi
    restart_restored "$UNIT"
    die "$s did not come back with the new carrier; restored previous config"
  fi
  carrier_pairing "$layers_changed"
}

edit_config() {
  local f s rc ed ldesc cdesc bak
  local -a edcmd
  if [ "$reality" = on ]; then
    ldesc="Reality on ($sni)"
  elif [ "${encrypt:-off}" = on ]; then
    ldesc="Reality off, AEAD encrypted"
  elif [ "${pkt_encrypt:-off}" = on ]; then
    ldesc="Reality off, packet-encrypted"
  else
    ldesc="Reality off, plain"
  fi
  cdesc=$(carrier_slug)
  [ -n "$cdesc" ] || cdesc="?"
  s=$(ask "Edit 1) nodes.json (chain)  2) core.json (workers, mtu, bbr)  3) Reality / layers ($ldesc)  4) Server IPs (${peer:-?})  5) Carrier ($cdesc)" "1")
  if [[ "$s" =~ ^(3|r|reality|cover|sni|layers)$ ]]; then
    change_tunnel_layers "$SLUG"
    return 0
  fi
  if [[ "$s" =~ ^(4|i|ip|ips|peer)$ ]]; then
    change_tunnel_ips "$SLUG"
    return 0
  fi
  if [[ "$s" =~ ^(5|carrier|type|proto|protocol)$ ]]; then
    change_tunnel_carrier "$SLUG"
    return 0
  fi

  case "$s" in 2|c|core|core.json) f="$DIR/core.json" ;; *) f="$DIR/nodes.json" ;; esac
  [ -f "$f" ] || die "no such file: $f"

  read -r -a edcmd <<< "${VISUAL:-${EDITOR:-}}" || true
  if [ "${#edcmd[@]}" -gt 0 ] && ! command -v "${edcmd[0]}" >/dev/null 2>&1; then
    say "${C_YE}warning${C_RST}: editor '${edcmd[0]}' not found; falling back"
    edcmd=()
  fi
  if [ "${#edcmd[@]}" -eq 0 ]; then
    for ed in nano vi; do
      if command -v "$ed" >/dev/null 2>&1; then edcmd=("$ed"); break; fi
    done
  fi
  [ "${#edcmd[@]}" -gt 0 ] || die "no editor found: set EDITOR"

  backup "$f"
  bak=$BACKUP
  say "editing $f   (backup: $bak)"
  "${edcmd[@]}" "$f" || say "the editor exited with an error; checking the file anyway"

  while :; do
    json_ok "$f" && rc=0 || rc=$?
    if [ "$rc" -eq 2 ]; then
      say "no python3 or jq here, so the JSON cannot be validated; the reload will show it"
      break
    fi
    [ "$rc" -eq 1 ] || break
    if command -v python3 >/dev/null 2>&1; then
      say "${C_RE}not valid JSON${C_RST}: $(python3 -m json.tool "$f" 2>&1 | tail -n 1)"
    else
      say "${C_RE}not valid JSON${C_RST}"
    fi
    s=$(ask "1) keep editing  2) restore the backup  3) reload anyway" "2")
    case "$s" in
      1) "${edcmd[@]}" "$f" || true ;;
      2) cp -f "$bak" "$f"; say "restored $f from the backup"; return 0 ;;
      3) break ;;
    esac
  done

  if [ "$f" = "$DIR/nodes.json" ]; then
    sync_edited_cover "$f"
    sync_edited_ports "$f"
    sync_edited_ips "$f"
  fi

  s=$(ask "Reload $UNIT now so this takes effect? (Y/n)" "y")
  case "$s" in n|N|no|NO) say "not reloaded; it applies on the next restart"; return 0 ;; esac
  systemctl restart "$UNIT" || true
  if unit_stable "$UNIT"; then
    say "${C_GR}reloaded${C_RST}: $UNIT, $(count_links) carrier link(s)"
  else
    say "${C_RE}$UNIT did not come back${C_RST}. Last log lines:"
    journalctl -u "$UNIT" --no-pager -n 15 || true
    s=$(ask "Restore the backup ($bak) and restart $UNIT? (Y/n)" "y")
    case "$s" in
      n|N|no|NO) ;;
      *)
        cp -f "$bak" "$f"
        if [ "$f" = "$DIR/nodes.json" ]; then
          sync_edited_ports "$f"
          sync_edited_ips "$f"
        fi
        restart_restored "$UNIT"
        if unit_stable "$UNIT"; then
          say "$SLUG: restored backup $bak and restarted"
        else
          say "${C_RE}$UNIT still did not come back after restoring $bak${C_RST}"
        fi
        ;;
    esac
  fi
}

# Upgrade older installs
# Patch managed tunnels in place (workers, BBR, multi-queue, binary) with .bak-pre-mq backups.

# Convert legacy [6, 17] deny list to carrier allowlist; skip if protocol count is not 1.
cap_upgrade() {
  local f=$1 p n
  grep -q '"dont-capture-protocols": \[6, 17\]' "$f" || return 1
  if grep -qE '"Ping(Server|Client)"' "$f"; then
    p=1
  else
    p=$(sed -n 's/.*"protoswap-tcp": *\([0-9][0-9]*\).*/\1/p' "$f" | sort -u)
  fi
  n=$(printf '%s\n' "$p" | grep -c '^[0-9][0-9]*$' || true)
  [ "$n" = 1 ] || return 1
  sed -i "s/\"dont-capture-protocols\": \[6, 17\]/\"capture-protocols\": [$p]/g" "$f"
}

# Add opaque-flow-mode auto to pre-1.5.3 ping RawSocket nodes that lack an explicit mode.
opq_upgrade() {
  local f=$1
  grep -qE '"Ping(Server|Client)"' "$f" || return 1
  grep -q '"opaque-flow-mode"' "$f" && return 1
  grep -qE '"multi-queue": (true|false)' "$f" || return 1
  sed -i -E 's/("multi-queue": (true|false)) \}/\1, "opaque-flow-mode": "auto" }/g' "$f"
}

# Replace legacy 1500 misc.mtu on udp tunnels with install.conf mtu or 1380; keep custom values.
udp_mtu_upgrade() {   # core.json nodes.json install.conf; 0 when it patched
  local want
  has_udp_nodes "$2" || return 1
  grep -qE '"mtu": *1500([^0-9]|$)' "$1" || return 1
  want=$(conf_get "$3" mtu)
  case "$want" in ''|0*|*[!0-9]*) want=1380 ;; esac
  sed -i -E "s/(\"mtu\": *)1500([^0-9]|\$)/\1$want\2/" "$1"
}

# nodes.json written for a pre-1.5.4 binary, about to run on a 1.5.4 one: 0 when it patched
udp_rename_upgrade() {
  grep -q '"TcpOverUdp\(Client\|Server\)"' "$1" || return 1
  sed -i -e 's/"TcpOverUdpServer"/"KcpServer"/g' -e 's/"TcpOverUdpClient"/"KcpClient"/g' "$1"
}

# Migrate pre-1.6 RawSocket bypass-conntrack and Ping* inline IPs to IpOverrider + opaque peer.
ping_v16_upgrade() {
  local f=$1 conf=${2:-}
  grep -qE '"bypass-conntrack"|"Ping(6)?(Server|Client)"' "$f" || return 1
  python3 - "$f" "$conf" <<'PY'
import json, sys

path, conf_path = sys.argv[1], sys.argv[2]
try:
    with open(path) as fh:
        data = json.load(fh)
except Exception:
    sys.exit(1)

nodes = data.get("nodes")
if not isinstance(nodes, list):
    sys.exit(1)

opaque_off = False
if conf_path:
    try:
        with open(conf_path) as cf:
            opaque_off = any(line.strip() == "opaque=off" for line in cf)
    except OSError:
        pass

net = None
for n in nodes:
    if isinstance(n, dict) and n.get("type") == "TunDevice":
        dip = (n.get("settings") or {}).get("device-ip", "")
        ip_only = dip.split("/", 1)[0]
        if ip_only.count(".") == 3:
            net = ip_only.rsplit(".", 1)[0]
            break

changed = False
for n in nodes:
    if isinstance(n, dict) and n.get("type") == "RawSocket":
        s = n.get("settings")
        if isinstance(s, dict) and "bypass-conntrack" in s:
            s.pop("bypass-conntrack", None)
            changed = True

def unique_name(base, taken):
    if base not in taken:
        taken.add(base)
        return base
    i = 1
    while f"{base}-{i}" in taken:
        i += 1
    name = f"{base}-{i}"
    taken.add(name)
    return name

taken = {n.get("name") for n in nodes if isinstance(n, dict) and n.get("name")}
by_name = {n.get("name"): n for n in nodes if isinstance(n, dict) and n.get("name")}

new_nodes = []
for n in nodes:
    if not isinstance(n, dict):
        new_nodes.append(n)
        continue
    ntype = n.get("type")
    if ntype not in ("PingServer", "PingClient"):
        new_nodes.append(n)
        continue

    ps = n.setdefault("settings", {})
    has_inline_ip = "local-ipv4" in ps or "peer-ipv4" in ps
    local_ip = ps.get("local-ipv4")
    peer_ip = ps.get("peer-ipv4")

    if ntype == "PingServer":
        rnode = next((x for x in nodes if isinstance(x, dict) and x.get("type") == "RawSocket" and x.get("next") == n.get("name")), None)
        can_migrate = bool(local_ip and peer_ip and net and rnode is not None)
    else:
        rnode = by_name.get(n.get("next"))
        can_migrate = bool(local_ip and peer_ip and net and rnode is not None and rnode.get("type") == "RawSocket")

    if has_inline_ip and not can_migrate:
        sys.exit(1)

    for old_k in ("ttl", "tos"):
        if old_k in ps:
            ps.pop(old_k, None)
            changed = True

    if can_migrate:
        ps.pop("local-ipv4", None)
        ps.pop("peer-ipv4", None)
        addr_name = unique_name("carrier-addr", taken)
        rs = rnode.setdefault("settings", {})
        if rs.get("opaque-flow-mode") == "auto" or ("opaque-flow-mode" not in rs and not opaque_off):
            rs["opaque-flow-mode"] = "peer"
        if ntype == "PingServer":
            over = {
                "name": addr_name,
                "type": "IpOverrider",
                "settings": {
                    "up":   {"source-ip": {"ipv4": f"{net}.2"}, "dest-ip": {"ipv4": f"{net}.1"}},
                    "down": {"source-ip": {"ipv4": local_ip},    "dest-ip": {"ipv4": peer_ip}},
                },
                "next": n["name"],
            }
            rnode["next"] = addr_name
            new_nodes.append(over)
            new_nodes.append(n)
        else:
            over = {
                "name": addr_name,
                "type": "IpOverrider",
                "settings": {
                    "up":   {"source-ip": {"ipv4": local_ip},    "dest-ip": {"ipv4": peer_ip}},
                    "down": {"source-ip": {"ipv4": f"{net}.1"}, "dest-ip": {"ipv4": f"{net}.2"}},
                },
                "next": rnode["name"],
            }
            n["next"] = addr_name
            new_nodes.append(n)
            new_nodes.append(over)
        changed = True
    else:
        new_nodes.append(n)

by_name = {n.get("name"): n for n in new_nodes if isinstance(n, dict) and n.get("name")}
for n in new_nodes:
    if not isinstance(n, dict) or n.get("type") != "RawSocket":
        continue
    rs = n.get("settings") or {}
    if rs.get("opaque-flow-mode") != "auto":
        continue
    mid = by_name.get(n.get("next"))
    if mid and mid.get("type") == "IpOverrider":
        nxt = by_name.get(mid.get("next"))
        if nxt and nxt.get("type") in ("PingServer", "Ping6Server"):
            rs["opaque-flow-mode"] = "peer"
            changed = True
for n in new_nodes:
    if not isinstance(n, dict) or n.get("type") not in ("PingClient", "Ping6Client"):
        continue
    mid = by_name.get(n.get("next"))
    if mid and mid.get("type") == "IpOverrider":
        rnode = by_name.get(mid.get("next"))
        if rnode and rnode.get("type") == "RawSocket":
            rs = rnode.get("settings") or {}
            if rs.get("opaque-flow-mode") == "auto":
                rs["opaque-flow-mode"] = "peer"
                changed = True

if not changed:
    sys.exit(1)

data["nodes"] = new_nodes
with open(path, "w") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
PY
}

# Rename TcpOverUdp* to Kcp* on all other tunnels before their next restart under a 1.5.4+ binary.
udp_rename_others() {   # except-slug (may be empty)
  local o f jr=0
  for o in $(tunnels_list); do
    [ "$o" != "$1" ] || continue
    f="$BASE/$o/nodes.json"
    [ -f "$f" ] || continue
    grep -q '"TcpOverUdp\(Client\|Server\)"' "$f" || continue
    cp -p "$f" "$f.bak-pre-kcp"
    if udp_rename_upgrade "$f"; then
      if declare -F json_ok >/dev/null 2>&1; then
        json_ok "$f" && jr=0 || jr=$?
        if [ "$jr" = 1 ]; then
          cp -f "$f.bak-pre-kcp" "$f"
          say "    $o: udp rename produced invalid JSON; restored $f.bak-pre-kcp" >&2
          continue
        fi
      fi
      say "    $o: udp nodes renamed to KcpClient/KcpServer for the new binary (backup nodes.json.bak-pre-kcp; applies at its next restart)" >&2
    fi
  done
  return 0
}

# Replace the shared binary atomically, keeping the one it replaces as $BIN.prev so a
# swap that turns out wrong can be undone by hand (cp -p $BIN.prev $BIN, restart).
replace_bin() {   # source path
  if [ -f "$BIN" ]; then cp -pf "$BIN" "$BIN.prev"; fi
  install -m 755 "$1" "$BIN.new" && mv -f "$BIN.new" "$BIN"
}

# Unmanaged units sharing $BIN are listed in dry-run/upgrade notices and never modified or restarted.
unmanaged_units() {
  local d s u
  for d in "$BASE"/*/; do
    [ -f "${d}nodes.json" ] && [ ! -f "${d}install.conf" ] || continue
    printf 'waterwall@%s\n' "$(basename "$d")"
  done
  while IFS= read -r u; do
    u=${u%.service}
    s=${u#waterwall@}
    [ -f "$BASE/$s/install.conf" ] || printf '%s\n' "$u"
  done < <(systemctl list-units 'waterwall@*' --all --no-legend --plain 2>/dev/null | awk '{print $1}')
  foreign_units 2>/dev/null || true
}

shared_note() {
  local u shown=""
  while IFS= read -r u; do
    [ -n "$u" ] || continue
    shown="$shown${shown:+, }$u"
  done < <(unmanaged_units | sort -u)
  [ -z "$shown" ] || say "           also runs this binary, not managed here: $shown (this installer never edits or restarts them; each picks up the new binary at its own next restart)"
}

upgrade_configs() {
  local ncpus min_unused mq conf d slug f w before after nbefore nafter jr cr seen=0 rc=0 newv recv target_v
  local cov_names cov_have cov_t capc opqc capch udpm udpr ping16 src sha bin_updated=0 binchg=0 flag sw cw was_active chg cur tdir="" swap=1 s others=0 want_restart sv swap_asked=0
  case "${workers:-0}" in ''|0?*|*[!0-9]*) die "--workers must be 0 or a whole number: $workers" ;; esac
  # --workers N forces N; otherwise raise single-worker installs to nproc while keeping explicit counts.
  flag=${workers:-0}
  if [ "$flag" -gt 64 ]; then die "--workers must be 1..64"; fi

  for conf in "$BASE"/*/install.conf; do
    [ -f "$conf" ] || continue
    seen=$((seen + 1))
  done
  if [ "$seen" -eq 0 ]; then say "no managed tunnels here."; return 0; fi

  # --only: every name must be a tunnel that exists here
  if [ -n "$only" ]; then
    for s in ${only//,/ }; do
      [ -f "$BASE/$s/install.conf" ] || die "--only: no tunnel named $s here (have: $(tunnels_list | tr '\n' ' '))"
    done
    for s in $(tunnels_list); do
      case ",$only," in *",$s,"*) ;; *) others=$((others + 1)) ;; esac
    done
    # the binary is shared: swapping it for a listed tunnel changes what every
    # other tunnel runs at its next restart, so that needs an explicit say-so
    if [ "$others" -gt 0 ] && [ "$swap_binary" != 1 ]; then swap=0; fi
  fi

  if [ "$dry" != 1 ]; then
    # installs from before umask 077 left the secret in world-readable files
    chmod 700 "$BASE"
    chmod -R go-rwx "$BASE"
  fi

  cur=$(bin_version "$BIN")
  dup_report || true

  if [ "$dry" = 1 ]; then
    say "preview only: this run writes, restarts and downloads nothing below"
    if [ "$swap" = 0 ]; then
      say "binary   : stays at ${cur:-unknown}; $others other tunnel(s) share it (--swap-binary to change it)"
    elif [ -n "$bin" ]; then
      [ -f "$bin" ] || die "--bin: no such file: $bin"
      [ -x "$bin" ] || die "--bin: not executable: $bin"
      target_v=$(bin_version "$bin")
      if cmp -s "$bin" "$BIN"; then
        say "binary   : already ${target_v:+v}${target_v:-unknown} ($bin)"
      else
        say "binary   : ${cur:-unknown} -> ${target_v:+v}${target_v:-$bin} (from $bin, then every active tunnel is restarted)"
        shared_note
      fi
    elif [ "$cur" = "${WW_VERSION#v}" ]; then
      say "binary   : already $WW_VERSION"
    else
      say "binary   : ${cur:-unknown} -> $WW_VERSION (downloaded or compiled, then every active tunnel is restarted)"
      shared_note
    fi
    if [ "$swap" = 1 ] && ver_ge "${target_v:-${WW_VERSION#v}}" 1.6.3 && ! ver_ge "${cur:-0}" 1.6.3 && [ -n "$(removed_nodes)" ]; then
      say "${C_RE}blocked${C_RST}: 1.6.3 removed UdpStatelessSocket and the old IpOverrider settings; update first: $(removed_nodes)"
    fi
    _UPG_TDIR=$(mktemp -d)
    tdir=$_UPG_TDIR
    trap '[ -z "${_UPG_TDIR:-}" ] || rm -rf "$_UPG_TDIR"' EXIT
    trap '[ -z "${_UPG_TDIR:-}" ] || rm -rf "$_UPG_TDIR"; exit 130' INT
    trap '[ -z "${_UPG_TDIR:-}" ] || rm -rf "$_UPG_TDIR"; exit 143' TERM
  elif [ "$swap" = 1 ]; then
    src=$(resolve_binary)
    if ! cmp -s "$src" "$BIN"; then
      shared_note
      # 1.5.3 changed the udp wire handshake (1.5.3 <-> 1.5.4 is compatible); warn before crossing 1.5.3.
      sv=$(bin_version "$src")
      [ -n "$sv" ] || [ -n "$bin" ] || sv=${WW_VERSION#v}
      if ! ver_ge "${cur:-0}" 1.5.3 && grep -qsE '"(TcpOverUdp|Kcp)(Client|Server)"' "$BASE"/*/nodes.json; then
        say "${C_YE}this box runs a udp carrier: 1.5.3 changed its wire protocol, so it stays down${C_RST}" >&2
        say "${C_YE}until the other end runs the same release - upgrade both ends together${C_RST}" >&2
        if [ -t 0 ] && [ -t 1 ]; then
          case "$(ask "Swap the binary on this box now?" "n")" in
            y|Y|yes) swap_asked=1 ;;
            *) rm -rf "$BASE/.staging"; say "left as it was."; return 0 ;;
          esac
        fi
      fi
      if ver_ge "${sv:-0}" 1.6.3 && ! ver_ge "${cur:-0}" 1.6.3 && [ -n "$(removed_nodes)" ]; then
        rm -rf "$BASE/.staging"
        die "1.6.3 removed UdpStatelessSocket and the old IpOverrider settings; update these tunnels first (nothing was changed): $(removed_nodes)"
      fi
      if ! ver_ge "${cur:-0}" 1.6.1 && ver_ge "${sv:-0}" 1.6.0 && grep -qsE '"Ping(Server|Client)"' "$BASE"/*/nodes.json; then
        say "${C_YE}this box runs a ping carrier: its wire format changed in 1.6.0 and again in 1.6.1 -${C_RST}" >&2
        say "${C_YE}it stays down until both ends run the same release, so upgrade them together${C_RST}" >&2
        if [ "$swap_asked" = 0 ] && [ -t 0 ] && [ -t 1 ]; then
          case "$(ask "Swap the binary on this box now?" "n")" in
            y|Y|yes) ;;
            *) rm -rf "$BASE/.staging"; say "left as it was."; return 0 ;;
          esac
        fi
      fi
      replace_bin "$src" || die "could not install the new binary as $BIN; nothing was restarted"
      bin_updated=1
      newv=$(bin_version "$BIN")
      say "updated binary $BIN -> ${newv:+v}${newv:-$WW_VERSION}"
    fi
    rm -rf "$BASE/.staging"
  else
    say "binary left at ${cur:-unknown}: $others other tunnel(s) share it (--swap-binary to change it)"
  fi
  sha=$(sha256sum "$BIN" 2>/dev/null | cut -d' ' -f1 || true)
  # capture settings need a 1.5.3 binary: judge by what will be running afterwards
  if [ "$bin_updated" = 1 ]; then
    cur=$(bin_version "$BIN")
  elif [ "$dry" = 1 ] && [ "$swap" = 1 ]; then
    if [ -n "$bin" ]; then
      if ! cmp -s "$bin" "$BIN"; then binchg=1; fi
      cur=${target_v:-$cur}
    else
      if [ "$cur" != "${WW_VERSION#v}" ]; then binchg=1; fi
      cur=${WW_VERSION#v}
    fi
  fi

  # Record the binary's reported version in install.conf (fall back to $WW_VERSION only when downloaded without output).
  recv=""
  if [ -n "$cur" ]; then recv="v$cur"
  elif [ "$bin_updated" = 1 ] && [ -z "$bin" ]; then recv=$WW_VERSION; fi

  # the binary is shared, so once it is 1.5.4 every tunnel on the box needs the new
  # node names, also the ones outside --only (they would fail at their next restart)
  if [ "$dry" != 1 ] && [ "$bin_updated" = 1 ] && ver_ge "${cur:-0}" 1.5.4; then
    udp_rename_others ""
  fi

  # report only: a cover site can go down or its certificate run out, and an upgrade is when
  # a box gets looked at. Nothing here changes or blocks the upgrade.
  cov_names=${only//,/ }
  [ -n "$only" ] || cov_names=$(tunnels_list)
  cov_have=0
  for cov_t in $cov_names; do
    if cover_of "$cov_t" >/dev/null 2>&1; then cov_have=1; break; fi
  done
  if [ "$cov_have" = 1 ]; then
    say ""
    say "Reality covers (report only, nothing is changed):"
    # shellcheck disable=SC2086
    cover_check_tunnels 1 $cov_names || true
  fi

  if [ "$dry" != 1 ]; then
    # new installs get the watchdog from install_all; upgrades have to add it too,
    # or the dashboard shows "?" links forever for the tunnels that already exist
    install_watchdog
    systemctl daemon-reload
  fi

  say ""
  say "updating $([ -n "$only" ] && echo "$only" || echo "every tunnel on this box") (BBR on; workers, min-unused, multi-queue, capture settings per tunnel)"
  for conf in "$BASE"/*/install.conf; do
    [ -f "$conf" ] || continue
    d=$(dirname "$conf")
    slug=$(basename "$d")
    [ -f "$d/nodes.json" ] || continue
    if [ -n "$only" ]; then
      case ",$only," in *",$slug,"*) ;; *) continue ;; esac
    fi

    sw=$(conf_get "$conf" workers)
    cw=$(sed -n 's/.*"workers": *\([0-9][0-9]*\).*/\1/p' "$d/core.json" 2>/dev/null | head -1) || cw=""
    case "$sw" in ''|0?*|*[!0-9]*) sw=0 ;; esac
    case "$cw" in ''|0?*|*[!0-9]*) cw=0 ;; esac
    ncpus=$flag
    if [ "$ncpus" -eq 0 ]; then
      if [ "$sw" -gt 0 ]; then ncpus=$sw
      elif [ "$cw" -gt 1 ]; then ncpus=$cw
      else ncpus=$(nproc 2>/dev/null || echo 1); fi
    fi
    [ "$ncpus" -ge 1 ] || ncpus=1
    [ "$ncpus" -le 64 ] || ncpus=64
    min_unused=$((64 / ncpus))
    [ "$min_unused" -ge 1 ] || min_unused=1
    if [ "$ncpus" -gt 1 ]; then mq=true; else mq=false; fi

    was_active=$(systemctl is-active "waterwall@$slug" 2>/dev/null) || was_active=""
    before=$(cat "$d/nodes.json" "$d/core.json" 2>/dev/null | sha256sum | cut -d' ' -f1)
    nbefore=$(sha256sum < "$d/nodes.json" | cut -d' ' -f1)

    if [ "$dry" = 1 ]; then
      # the same patches, on a scratch copy
      w="$tdir/$slug"; mkdir -p "$w"
      cp -p "$d/nodes.json" "$w/nodes.json"
      if [ -f "$d/core.json" ]; then cp -p "$d/core.json" "$w/core.json"; fi
    else
      w=$d
      # Add watchdog as report-only (no-watchdog) when upgrading tunnels that had no watchdog timer.
      if ! systemctl is-enabled --quiet "waterwall-watchdog@$slug.timer" 2>/dev/null && [ ! -f "$d/no-watchdog" ]; then
        : > "$d/no-watchdog"
        say "  $slug: watchdog added report-only (rm $d/no-watchdog to let it restart the tunnel)"
      fi
      systemctl enable --quiet "waterwall-watchdog@$slug.timer" 2>/dev/null || true
      systemctl start "waterwall-watchdog@$slug.timer" 2>/dev/null || true
      for f in nodes.json core.json; do
        [ -f "$d/$f" ] || continue
        cp -p "$d/$f" "$d/$f.bak-pre-mq"
      done
    fi

    if [ -f "$w/core.json" ]; then
      sed -i -e "s/\"workers\": *[0-9][0-9]*/\"workers\": $ncpus/" \
             -e 's/"try-enabling-bbr": *false/"try-enabling-bbr": true/' "$w/core.json"
      if ver_ge "${cur:-0}" 1.6.3 && ! grep -q '"tcp-tune"' "$w/core.json"; then
        sed -i 's/"misc": *{/"misc": { "tcp-tune": false,/' "$w/core.json"
      fi
      # stop the second, unbounded copy of every line: journald already has it
      if command -v python3 >/dev/null 2>&1; then
        python3 - "$w/core.json" <<'PYLOG'
import json, sys
p = sys.argv[1]
try:
    with open(p, encoding="utf-8") as fh:
        d = json.load(fh)
except (OSError, json.JSONDecodeError):
    sys.exit(0)
path = (d.get("log") or {}).get("path") or "log/"
want = {"path": path,
        "core":     {"loglevel": "INFO",  "file": "", "console": True},
        "internal": {"loglevel": "WARN",  "file": "", "console": True},
        "network":  {"loglevel": "ERROR", "file": "", "console": True},
        "dns":      {"loglevel": "ERROR", "file": "", "console": True}}
if d.get("log") != want:
    d["log"] = want
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=2)
        fh.write("\n")
PYLOG
      else
        say "  $slug: no python3 here, core.json logging left alone (Tunnel Management -> 3 can edit it)"
      fi
    fi
    sed -i -e "s/\"minimum-unused\": *[0-9][0-9]*/\"minimum-unused\": $min_unused/g" \
           -e "s/\"multi-queue\": *true/\"multi-queue\": $mq/g" \
           -e "s/\"multi-queue\": *false/\"multi-queue\": $mq/g" \
           -e "s/\"dont-capture-protocols\": \[6, 17\] }/\"dont-capture-protocols\": [6, 17], \"multi-queue\": $mq }/g" \
           -e "s/\"dont-capture-protocols\": \[6, 17\], \"bypass-conntrack\": true }/\"dont-capture-protocols\": [6, 17], \"bypass-conntrack\": true, \"multi-queue\": $mq }/g" \
           "$w/nodes.json"

    # 1.5.3+: capture only the carrier's own protocol instead of everything but
    # tcp/udp, and let the ping carrier steer by peer
    capch=0 capc=0 opqc=0 udpm=0 udpr=0 ping16=0
    # before the capture backup below: a capture rollback must not bring the old
    # node names / pre-1.6 Ping* or bypass-conntrack fields back under a newer binary
    if ver_ge "${cur:-0}" 1.5.4 && udp_rename_upgrade "$w/nodes.json"; then udpr=1; fi
    if [ -f "$w/core.json" ] && udp_mtu_upgrade "$w/core.json" "$w/nodes.json" "$conf"; then udpm=1; fi
    if ver_ge "${cur:-0}" 1.6.0 && ping_v16_upgrade "$w/nodes.json" "$conf"; then ping16=1; fi
    if ver_ge "${cur:-0}" 1.5.3; then
      cp -p "$w/nodes.json" "$w/nodes.json.bak-pre-cap"
      if cap_upgrade "$w/nodes.json"; then capc=1; capch=1; fi
      if ! ver_ge "${cur:-0}" 1.6.0 && opq_upgrade "$w/nodes.json"; then opqc=1; capch=1; fi
    fi

    json_ok "$w/nodes.json" && jr=0 || jr=$?
    cr=0
    if [ -f "$w/core.json" ]; then json_ok "$w/core.json" && cr=0 || cr=$?; fi
    if [ "$jr" = 1 ] || [ "$cr" = 1 ]; then
      if [ "$dry" = 1 ]; then
        say "$slug: ${C_RE}the patches would leave invalid JSON${C_RST} - nothing would be written for it"
      else
        say "$slug: ${C_RE}invalid JSON after patch${C_RST}; restored the backup"
        if [ -f "$d/nodes.json.bak-pre-mq" ]; then cp -f "$d/nodes.json.bak-pre-mq" "$d/nodes.json"; fi
        if [ -f "$d/core.json.bak-pre-mq" ]; then cp -f "$d/core.json.bak-pre-mq" "$d/core.json"; fi
      fi
      rc=1
      continue
    fi
    if grep -q '"RawSocket"' "$w/nodes.json" && ! grep -q '"multi-queue"' "$w/nodes.json"; then
      say "$slug: ${C_YE}multi-queue was not added${C_RST} (unusual formatting) - use Tunnel Management -> 3"
      rc=1
    fi

    after=$(cat "$w/nodes.json" "$w/core.json" 2>/dev/null | sha256sum | cut -d' ' -f1)
    nafter=$(sha256sum < "$w/nodes.json" | cut -d' ' -f1)

    if [ "$dry" = 1 ]; then
      chg=""
      if [ "$binchg" = 1 ]; then chg="$chg binary;"; fi
      if [ "$(sha256sum < "$d/core.json" 2>/dev/null | cut -d' ' -f1)" != "$(sha256sum < "$w/core.json" 2>/dev/null | cut -d' ' -f1)" ]; then chg="$chg core.json (workers/logging/bbr/tcp-tune);"; fi
      if [ "$udpr" = 1 ]; then chg="$chg udp nodes TcpOverUdp* -> Kcp* (the 1.5.4 names);"; fi
      if [ "$udpm" = 1 ]; then chg="$chg udp datagram size 1500 -> $(grep -oE '"mtu": *[0-9]+' "$w/core.json" | grep -oE '[0-9]+$');"; fi
      if [ "$nbefore" != "$nafter" ]; then
        chg="$chg nodes.json (min-unused/multi-queue"
        if [ "$capc" = 1 ]; then chg="$chg, capture-protocols"; fi
        if [ "$opqc" = 1 ]; then chg="$chg, opaque-flow-mode auto"; fi
        if [ "$ping16" = 1 ]; then chg="$chg, ping 1.6 schema / bypass-conntrack removed"; fi
        chg="$chg);"
      fi
      if [ -f "$UNITDIR/waterwall@$slug.service.d/tun.conf" ] &&
         ! grep -q ww-guard "$UNITDIR/waterwall@$slug.service.d/tun.conf"; then chg="$chg start guard;"; fi
      want_restart=no
      if [ "$was_active" = active ] && { [ "$before" != "$after" ] || [ "$binchg" = 1 ]; }; then want_restart=yes; fi
      say "$slug ($([ "$was_active" = active ] && echo running || echo "not running")): ${chg:- nothing to change}"
      say "    restart: $want_restart"
      continue
    fi

    if refresh_dropin "$slug"; then systemctl daemon-reload; fi

    conf_set "$conf" bin_sha "$sha"
    if [ -n "$recv" ]; then conf_set "$conf" ww_version "$recv"; fi
    if [ "$flag" -gt 0 ]; then conf_set "$conf" workers "$flag"; fi

    if [ "$before" = "$after" ] && [ "$bin_updated" = 0 ]; then
      if [ "$was_active" = active ]; then
        say "$slug: already current, left running"
      else
        say "$slug: already current, stopped"
      fi
      continue
    fi
    # never start something that was stopped: an old duplicate left disabled here
    # would otherwise come up and fight the live tunnel for the same tun/port
    if [ "$was_active" != active ]; then
      say "$slug: ${C_YE}updated while stopped${C_RST} - it takes effect when you start it"
      continue
    fi
    # Treat failed restart and failed stability check identically so capture rollback always runs.
    if systemctl restart "waterwall@$slug" && unit_stable "waterwall@$slug"; then
      say "$slug: ${C_GR}updated and restarted${C_RST} (workers=$ncpus, min-unused=$min_unused, multi-queue=$mq)"
    elif [ "$capch" = 1 ]; then
      # Put back the pre-capture backup when capture settings are the only change on a current binary.
      cp -f "$d/nodes.json.bak-pre-cap" "$d/nodes.json"
      restart_restored "waterwall@$slug"
      if unit_stable "waterwall@$slug"; then
        say "$slug: ${C_RE}WaterWall refused the new capture settings${C_RST}; restored the old capture settings and it is running on them: journalctl -u waterwall@$slug -n 20"
      else
        say "$slug: ${C_RE}WaterWall refused the new capture settings${C_RST}; restored the old capture settings, but it is ${C_RE}still not up${C_RST}: journalctl -u waterwall@$slug -n 20"
      fi
      rc=1
    elif [ "$before" != "$after" ]; then
      if [ -f "$d/nodes.json.bak-pre-mq" ]; then cp -f "$d/nodes.json.bak-pre-mq" "$d/nodes.json"; fi
      if [ -f "$d/core.json.bak-pre-mq" ]; then cp -f "$d/core.json.bak-pre-mq" "$d/core.json"; fi
      restart_restored "waterwall@$slug"
      if unit_stable "waterwall@$slug"; then
        say "$slug: ${C_RE}did not come back with the new settings${C_RST}; restored the previous config and it is running: journalctl -u waterwall@$slug -n 20"
      else
        say "$slug: ${C_RE}did not come back${C_RST}; restored the previous config, but it is ${C_RE}still not up${C_RST}: journalctl -u waterwall@$slug -n 20"
      fi
      rc=1
    else
      say "$slug: ${C_RE}did not come back${C_RST}: journalctl -u waterwall@$slug -n 20"
      rc=1
    fi
  done
  if [ "$dry" = 1 ]; then
    rm -rf "$tdir"; _UPG_TDIR=""
    trap - EXIT INT TERM
    if bbr_persist_needed; then say "bbr      : would be kept across reboots (sysctl.d + modules-load.d)"; fi
  else
    systemctl daemon-reload
    persist_bbr
  fi
  return "$rc"
}

# Log space
# WaterWall file logs are unrotated and duplicate journald; new installs disable them and --prune-logs cleans old ones.

prune_logs() {
  local d f has_logs sz total=0 jr s
  say ""
  say "tunnel log files under $BASE:"
  for d in "$BASE"/*/log; do
    [ -d "$d" ] || continue
    has_logs=0
    for f in "$d"/*.log; do [ -f "$f" ] && { has_logs=1; break; }; done
    if [ "$has_logs" = 0 ]; then
      rmdir "$d" 2>/dev/null || true
      continue
    fi
    sz=$(du -sk "$d" 2>/dev/null | cut -f1)
    case "$sz" in ''|*[!0-9]*) sz=0 ;; esac
    total=$((total + sz))
    say "  $(du -sh "$d" 2>/dev/null | cut -f1)  $d"
  done
  [ "$total" -gt 0 ] || say "  none"
  jr=$(journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[BKMGT]' | head -1) || jr=""
  say ""
  say "  tunnel files:   $((total / 1024)) MB"
  say "  system journal: ${jr:-unknown} - shared with every service on this box"
  say ""
  say "  new and upgraded tunnels write no log files; journald keeps one bounded copy."
  if [ "$total" -gt 0 ]; then
    s=$(ask "Delete the tunnel log files listed above? (y/N)" "n")
    case "$s" in
      y|Y|yes|YES)
        rm -f "$BASE"/*/log/*.log
        rmdir "$BASE"/*/log 2>/dev/null || true
        say "log files removed"
        ;;
      *) say "left in place" ;;
    esac
  fi
  s=$(ask "Vacuum the system journal to 200 MB? affects every service here (y/N)" "n")
  case "$s" in
    y|Y|yes|YES) journalctl --vacuum-size=200M 2>&1 | tail -n 2 ;;
    *) say "journal untouched" ;;
  esac
}


# Benchmark
# Throwaway unencrypted tunnel + local TCP sink to measure raw carrier MB/s.

write_bench_py() {
  mkdir -p "$DIR"
  cat > "$DIR/bench.py" <<'PY'
import socket, sys, time

# Send 8-byte big-endian length and read byte-count ack instead of half-close (WaterWall drops half-closed return traffic).
# Reports bytes confirmed by the exit over elapsed time across probe and measured connections.

def sink(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    print("sink listening on 127.0.0.1:%d" % port, flush=True)
    while True:
        c, _ = s.accept()
        # a connection that stalls must not hold the sink: the measured push would
        # queue behind it and read as "stalled"
        c.settimeout(60)
        total = 0
        try:
            hdr = b""
            while len(hdr) < 8:
                d = c.recv(8 - len(hdr))
                if not d:
                    break
                hdr += d
            if len(hdr) == 8:
                want = int.from_bytes(hdr, "big")
                while total < want:
                    d = c.recv(min(1 << 16, want - total))
                    if not d:
                        break
                    total += len(d)
                c.sendall(b"%d\n" % total)
        except OSError:
            pass
        finally:
            c.close()
        print("sink received %d bytes" % total, flush=True)

def push(port, nbytes, send_timeout, ack_timeout):
    """bytes the sink confirmed, or an error string"""
    buf = b"\0" * (1 << 16)
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=15)
        s.settimeout(send_timeout)
        s.sendall(nbytes.to_bytes(8, "big"))
        sent = 0
        while sent < nbytes:
            sent += s.send(buf if nbytes - sent >= len(buf) else buf[:nbytes - sent])
        s.settimeout(ack_timeout)
        reply = b""
        while not reply.endswith(b"\n"):
            d = s.recv(64)
            if not d:
                break
            reply += d
        s.close()
    except (socket.timeout, TimeoutError):
        return "stalled: no progress for %d s" % send_timeout
    except OSError as e:
        return "failed: %s" % (e.strerror or e)
    try:
        return int(reply.strip())
    except ValueError:
        return "failed: the exit closed without confirming any bytes"

def probe(port):
    # one byte through the tunnel and its confirmation: the carrier really works
    r = push(port, 1, 10, 10)
    print("ok" if r == 1 else "no: %s" % r)
    return 0 if r == 1 else 1

def send(port, mb):
    target = mb << 20
    t = time.time()
    r = push(port, target, 20, 120)
    dt = time.time() - t
    if isinstance(r, str):
        print("%s after %.0f s" % (r, dt))
        return 1
    got = r / 1048576.0
    if r < target:
        print("only %.1f of %d MB arrived (%.1f s)" % (got, mb, dt))
        return 1
    print("%.1f MB delivered in %.2f s = %.2f MB/s" % (got, dt, got / max(dt, 1e-9)))
    return 0

if sys.argv[1] == "sink":
    sink(int(sys.argv[2]))
elif sys.argv[1] == "probe":
    sys.exit(probe(int(sys.argv[2])))
else:
    sys.exit(send(int(sys.argv[2]), int(sys.argv[3])))
PY
}

# Binary-search DF pings for max path MTU; requires 576B reply first to distinguish filtering from oversize.
probe_path_mtu() {
  local peer=$1 lo=576 hi=1500 mid flag=-4 ovh=28
  case "$peer" in *:*) flag=-6; lo=1280; ovh=48 ;; esac
  command -v ping >/dev/null 2>&1 || return 1
  ping "$flag" -M "do" -c 2 -W 1 -s $((lo - ovh)) -- "$peer" >/dev/null 2>&1 || return 1
  while [ "$lo" -lt "$hi" ]; do
    mid=$(( (lo + hi + 1) / 2 ))
    if ping "$flag" -M "do" -c 2 -W 1 -s $((mid - ovh)) -- "$peer" >/dev/null 2>&1; then lo=$mid; else hi=$((mid - 1)); fi
  done
  printf '%s\n' "$lo"
}

# What a probed path MTU means for the tun device-mtu: $1 path MTU, $2 carrier kind
mtu_advice() {
  local path=$1 kind_=$2 over=0 fit
  local cur=${MTU:-$(kind=$kind_ default_mtu)}
  case "$kind_" in ping) over=10 ;; ping6) over=9 ;; ping6-6in4) over=49 ;; esac
  [ "${pkt_encrypt:-off}" != on ] || over=$((over + 40))   # nonce + tag of packet-mode encryption
  fit=$((path - over))
  ADV_FIT=$fit      # read by menu_probe_mtu, which offers to apply it
  say "path MTU : $path bytes to $peer"
  case "$kind_" in
    raw|ping|ping6|ping6-6in4|udp|enet|gns)
      # raw/ping*: the tun device-mtu; udp/enet/gns: the datagram size
      local what=device-mtu
      case "$kind_" in udp|enet|gns) what="$kind_ datagram size" ;; esac
      if [ "$cur" -le "$fit" ]; then
        say "$what $cur fits (the carrier adds $over bytes); no --mtu needed"
      else
        say "${C_YE}$what $cur is too big for this path${C_RST}: use --mtu $fit on both ends"
      fi
      ;;
    *) say "the $kind_ carrier is sized by the kernel, so the path MTU is informational (largest packet to $peer is $path)" ;;
  esac
}

# Identify local ping or legacy deny-list tunnels that swallow ICMP when DF probes get no reply.
no_echo_diagnosis() {
  local f s ping_t="" old_t=""
  for f in "$BASE"/*/nodes.json; do
    [ -f "$f" ] || continue
    s=$(basename "$(dirname "$f")")
    systemctl is-active --quiet "waterwall@$s.service" 2>/dev/null || continue
    if grep -qE '"type": *"Ping(6)?(Client|Server)"' "$f"; then ping_t="$ping_t $s"
    elif grep -q '"dont-capture-protocols"' "$f"; then old_t="$old_t $s"; fi
  done
  say "${C_YE}no echo came back${C_RST} from $1. Nothing measured."
  if [ -n "$ping_t" ]; then
    say "  - running ping carrier(s) here capture the echo replies:$ping_t (stop one, probe, start it again)"
  fi
  if [ -n "$old_t" ]; then
    say "  - raw tunnel(s) on the old capture filter swallow ICMP too:$old_t ($0 --upgrade converts them)"
  fi
  if [ -z "$ping_t$old_t" ]; then
    say "  - no tunnel here captures ICMP, so the replies are not arriving: the peer or the path drops ping."
    say "    Check from another host; 'tcpdump -ni any icmp and host $1' shows whether a reply ever reaches this box."
  fi
}

probe_mtu_cmd() {   # --probe-mtu --peer HOST
  local pm
  [ -n "$peer" ] || die "--probe-mtu needs --peer HOST"
  case "$peer" in ''|-*|*[!A-Za-z0-9.:-]*) die "--peer is not a host name or address: $peer" ;; esac
  if [ -n "$mtu" ]; then
    case "$mtu" in 0*|*[!0-9]*) die "--mtu must be a whole number: $mtu" ;; esac
    [ "$mtu" -ge 576 ] && [ "$mtu" -le 1500 ] || die "--mtu must be 576..1500: $mtu"
    MTU=$mtu
  fi
  say "probing the path to $peer with DF pings (about 10 sizes) ..."
  if pm=$(probe_path_mtu "$peer"); then
    kind=${carrier_spec:-raw}
    case "$kind" in tcp|udp|enet|gns|rtmp|ping|ping6|ping6-6in4) ;; 6in4) kind=ping6-6in4 ;; *) kind=raw ;; esac
    mtu_advice "$pm" "$kind"
  else
    no_echo_diagnosis "$peer"
    return 1
  fi
}

# Offer path MTU probe on new raw/ping prompts before creating the tun; skip on named CLI runs.
ask_mtu_check() {
  local a pm fit over=0 def_mtu
  def_mtu=$(default_mtu)
  a=$(ask "Check the path MTU to $peer first? (Y/n)" "y")
  case "$a" in n|N|no|NO) return 0 ;; esac
  say "    probing (about 10 DF pings) ..."
  if ! pm=$(probe_path_mtu "$peer"); then
    say "    no echo came back (ICMP does not reach this box): keeping device-mtu $def_mtu"
    return 0
  fi
  case "$kind" in ping) over=10 ;; ping6) over=9 ;; ping6-6in4) over=49 ;; esac
  [ "${pkt_encrypt:-off}" != on ] || over=$((over + 40))
  fit=$((pm - over))
  if [ "$fit" -ge "$def_mtu" ]; then
    say "    path MTU $pm: the default device-mtu $def_mtu fits"
    return 0
  fi
  [ "$fit" -ge 576 ] || fit=576
  a=$(ask "Path MTU is $pm, too small for $def_mtu: device-mtu" "$fit")
  case "$a" in ''|0*|*[!0-9]*) die "device-mtu must be a whole number: $a" ;; esac
  mtu=$a
  mtu_probed=1
}

# menu entry: probe any peer, defaulting to the peer of one of this box's tunnels
menu_probe_mtu() {
  local def="" picked="" cur a
  reset_state
  ADV_FIT=""
  if [ -n "$(tunnels_list)" ] && pick_tunnel; then def=$peer; carrier_spec=$kind; picked=$SLUG; fi
  peer=$(ask "Peer to probe (IPv4 address or host name)" "$def")
  probe_mtu_cmd || return 0
  # a tunnel with a tun device can take the number straight away
  if [ -n "$picked" ] && [ "$peer" = "$def" ] && [ -n "${ADV_FIT:-}" ] && { is_tun_kind || is_udp_kind; }; then
    cur=${MTU:-$(default_mtu)}
    if [ "$ADV_FIT" -lt "$cur" ]; then
      a=$(ask "Apply MTU $ADV_FIT to $picked now? It restarts the tunnel (y/N)" "n")
      case "$a" in y|Y|yes|YES) apply_mtu "$picked" "$ADV_FIT" ;; *) say "nothing changed." ;; esac
    else
      a=$(ask "Set a different MTU on $picked? A number up to $ADV_FIT, or Enter to keep $cur" "")
      case "$a" in
        '') ;;
        0*|*[!0-9]*) say "not a number: $a" ;;
        *) if [ "$a" -gt "$ADV_FIT" ]; then say "$a is above what this path carries ($ADV_FIT); nothing changed."
           else apply_mtu "$picked" "$a"; fi ;;
      esac
    fi
  fi
}

# Patch MTU on one end, back up .bak-pre-mtu, restart if active, and roll back on failure.
apply_mtu() {   # slug mtu
  local s=$1 m=$2 d cur was jr=0 nr=0 conf f key def_mtu kind_conf pkt_conf gns_f="" gns_cur=""
  d="$BASE/$s"; conf="$d/install.conf"
  [ -f "$conf" ] || die "no tunnel named $s here (have: $(tunnels_list | tr '\n' ' '))"
  case "$m" in ''|0*|*[!0-9]*) die "--set-mtu must be a whole number: $m" ;; esac
  if [ "$m" -lt 576 ] || [ "$m" -gt 1500 ]; then die "--set-mtu must be 576..1500: $m"; fi
  kind_conf=$(conf_get "$conf" carrier)
  pkt_conf=$(conf_get "$conf" pkt_encrypt)
  def_mtu=$(kind=$kind_conf pkt_encrypt=${pkt_conf:-off} default_mtu)
  [ -f "$d/nodes.json" ] || die "$s: missing nodes.json"
  # raw/ping*: the tun device-mtu in nodes.json; udp/enet/gns: core misc.mtu (+ Gns send-mtu)
  if grep -q '"TunDevice"' "$d/nodes.json"; then f=$d/nodes.json; key=device-mtu
  elif has_udp_nodes "$d/nodes.json" || grep -qE '"(Enet|Gns)(Client|Server)"' "$d/nodes.json"; then
    [ -f "$d/core.json" ] || die "$s: missing core.json"
    f=$d/core.json; key=mtu
    if grep -qE '"Gns(Client|Server)"' "$d/nodes.json" && grep -qE '"send-mtu": *[0-9]+' "$d/nodes.json"; then
      gns_f=$d/nodes.json
    fi
  else die "$s is a ${kind_conf:-tcp} carrier: the kernel sizes its packets, there is no MTU to set"; fi
  cur=$(grep -oE "\"$key\": *[0-9]+" "$f" | head -1 | grep -oE '[0-9]+$') || cur=""
  [ -n "$cur" ] || die "$s: no $key in $(basename "$f") (unusual formatting); use Tunnel Management -> 3 to edit it"
  if [ -n "$gns_f" ]; then gns_cur=$(grep -oE '"send-mtu": *[0-9]+' "$gns_f" | head -1 | grep -oE '[0-9]+$') || gns_cur=""; fi
  if [ "$cur" = "$m" ] && { [ -z "$gns_f" ] || [ "$gns_cur" = "$m" ]; }; then say "$s already runs $key $m"; return 0; fi
  if [ "$dry" = 1 ]; then say "would change $s: $key $cur -> $m (restarts it if running)"; return 0; fi
  was=$(systemctl is-active "waterwall@$s" 2>/dev/null) || was=""
  cp -p "$f" "$f.bak-pre-mtu"
  sed -i -E "s/(\"$key\": *)[0-9]+/\1$m/g" "$f"
  json_ok "$f" && jr=0 || jr=$?
  if [ "$jr" = 1 ]; then
    cp -f "$f.bak-pre-mtu" "$f"
    die "$s: the patch left invalid JSON; restored the old $(basename "$f")"
  fi
  if [ -n "$gns_f" ]; then
    cp -p "$gns_f" "$gns_f.bak-pre-mtu"
    sed -i -E "s/(\"send-mtu\": *)[0-9]+/\1$m/g" "$gns_f"
    json_ok "$gns_f" && nr=0 || nr=$?
    if [ "$nr" = 1 ]; then
      cp -f "$f.bak-pre-mtu" "$f"
      cp -f "$gns_f.bak-pre-mtu" "$gns_f"
      die "$s: the patch left invalid JSON; restored the old nodes.json and core.json"
    fi
  fi
  sed -i '/^mtu=/d' "$conf"
  if [ "$m" != "$def_mtu" ]; then printf 'mtu=%s\n' "$m" >> "$conf"; fi
  if [ "$was" != active ]; then
    say "$s: $key $cur -> $m saved; it applies when the tunnel starts"
  elif systemctl restart "waterwall@$s" && unit_stable "waterwall@$s"; then
    say "$s: ${C_GR}$key $cur -> $m, restarted${C_RST}"
  else
    cp -f "$f.bak-pre-mtu" "$f"
    [ -z "$gns_f" ] || cp -f "$gns_f.bak-pre-mtu" "$gns_f"
    sed -i '/^mtu=/d' "$conf"
    if [ "$cur" != "$def_mtu" ]; then printf 'mtu=%s\n' "$cur" >> "$conf"; fi
    restart_restored "waterwall@$s"
    die "$s did not come back with $key $m; restored $cur (journalctl -u waterwall@$s -n 20)"
  fi
  say "other end: run the same there (Tunnel Management -> 6, or ww-install.sh --set-mtu $m --name <its tunnel name>)"
}

bench_sink() {   # exit: serve the transfer, then tell the operator what to run
  local p=${exit_target##*:} spid
  command -v python3 >/dev/null 2>&1 || die "python3 is required for the bench sink"
  write_bench_py
  stop_bench_sink "$DIR"
  nohup python3 "$DIR/bench.py" sink "$p" </dev/null >"$DIR/sink.log" 2>&1 9>&- &
  spid=$!
  echo "$spid" > "$DIR/sink.pid"
  sleep 1
  kill -0 "$spid" 2>/dev/null || die "bench sink did not start on port $p: $(tail -n 3 "$DIR/sink.log" 2>/dev/null || true)"
  say ""
  say "sink    : $(tail -n 1 "$DIR/sink.log" 2>/dev/null || echo 'did not start')"
  say "exit    : $exit_target"
  say "carrier : $port  ($(carrier_label))"
  say ""
  say "now run this on the entry box (it measures and removes its own bench tunnel):"
  say ""
  say "  ${C_CY}bash ww-install.sh entry $(pairing_cmd)${C_RST}"
  say ""
  say "afterwards: Tunnel Management -> 2 here, remove $SLUG"
}

bench_run() {   # entry: wait for the peer, push BENCH_MB, report, tear down
  local n out rc=0 pm pr="" t0=$SECONDS
  command -v python3 >/dev/null 2>&1 || die "python3 is required for the bench sender"
  write_bench_py
  say ""
  say "waiting for $peer on port $port ..."
  # Wait up to 120s for a 1-byte ack; conntrack link counts alone can false-positive on dropped datagrams.
  while [ $((SECONDS - t0)) -lt 120 ]; do
    pr=$(timeout 25 python3 "$DIR/bench.py" probe "$users_port" 2>&1) && break
    sleep 2
  done
  n=$(count_links)
  if [ "$pr" != ok ]; then
    say "${C_YE}nothing crosses the tunnel after $((SECONDS - t0)) s${C_RST} (${pr:-no answer}; carrier links: $n)"
    say "is the bench running on the exit box? tunnel $SLUG is left installed here; remove it with Tunnel Management -> 2."
    return 1
  fi
  # a ping carrier captures the echo replies this probe waits for, so it is skipped there
  if ! is_ping_kind; then
    if pm=$(probe_path_mtu "$peer"); then mtu_advice "$pm" "$kind"; else say "path MTU : not measured (no ICMP echo from $peer)"; fi
  fi
  say "links: $n - sending $BENCH_MB MB through 127.0.0.1:$users_port ..."
  if out=$(timeout 180 python3 "$DIR/bench.py" send "$users_port" "$BENCH_MB" 2>&1); then rc=0; else rc=$?; fi
  say ""
  if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q 'MB/s'; then
    say "${C_GR}bench${C_RST}: $out   [$(carrier_label), $peer]"
  else
    [ -n "$out" ] || out="no result (rc $rc$([ "$rc" = 124 ] && echo ', timed out after 180 s'))"
    say "${C_YE}bench${C_RST}: $out"
    say "the bulk transfer did not complete on this path."
  fi
  say ""
  remove_now
  say "exit: Tunnel Management -> 2 there, remove $SLUG (the sink dies with it)"
}

report() {
  local st stc links
  sleep 1
  if unit_stable "$UNIT"; then st=active; else st=INACTIVE; fi
  if [ "$st" = active ]; then stc="${C_GR}$st${C_RST}"; else stc="${C_RE}$st${C_RST}"; fi
  links=$(wait_for_links)

  say ""
  say "================ ww-install ================"
  say "script  : $INSTALLER_VERSION ($SCRIPT_ID, rev $SCRIPT_REV)"
  say "tunnel  : $SLUG   ($UNIT)"
  say "role    : $role"
  say "peer    : $peer"
  say "carrier : $port  ($(carrier_label)$( [ "$reality" = on ] && echo ', reality' )$( [ "$encrypt" = on ] && echo ', encrypted' )$( [ "${pkt_encrypt:-off}" = on ] && echo ', packet-encrypted' ))"
  case "$kind" in
    raw)  say "spoof   : source ${ssrc:-none}   peer-source ${sdst:-none}   tun $TUN ($NET.0/24)" ;;
    ping|ping6|ping6-6in4) say "icmp    : $local_ip -> $peer   tun $TUN ($NET.0/24)   inner port $port" ;;
  esac
  if [ "$role" = entry ]; then
    say "users   : ${users_addr:-127.0.0.1}:$users_port"
  else
    say "exit    : $exit_target"
  fi
  say "state   : $stc"
  if [ "$links" = '?' ]; then
    say "tunnel  : carrier links not countable here (no conntrack for the udp listener); test it with menu 2, [t]"
  elif [ "$links" -gt 0 ]; then
    say "tunnel  : ${C_GR}connected${C_RST}, $links carrier link(s)"
  else
    say "tunnel  : ${C_YE}no carrier links yet${C_RST}"
  fi
  say ""
  say "secret  : ${C_YE}$pass${C_RST}"
  pairing
  say "logs    : journalctl -u $UNIT -f"
  say "config  : $DIR/nodes.json"
  say "============================================"

  if [ "$st" != active ]; then
    journalctl -u "$UNIT" --no-pager -n 15 || true
    return 1
  fi
  return 0
}

# Take over an unmanaged install

jp()   { grep -o "$1" | head -1 || true; }                     # reads stdin
jnum() { printf '%s\n' "$1" | grep -oE '[0-9]+' | head -1 || true; }

# Walk nodes.json into 1..N independent reverse chains plus any orphaned nodes,
# writing per-chain nodes.json and shell metadata into $2.
adopt_analyze_py() {
  python3 - "$1" "$2" <<'PY'
import ipaddress, json, os, re, shlex, sys

src, outdir = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8") as fh:
    doc = json.load(fh)

nodes = doc.get("nodes") or []
by_name = {n.get("name"): n for n in nodes if isinstance(n, dict) and n.get("name")}
order = {n.get("name"): i for i, n in enumerate(nodes) if isinstance(n, dict) and n.get("name")}

# Undirected adjacency across next, Bridge pair, and RealityServer destination
adj = {name: set() for name in by_name}
for name, n in by_name.items():
    st = n.get("settings") or {}
    for target in (n.get("next"), st.get("pair"), st.get("destination")):
        if isinstance(target, str) and target in by_name:
            adj[name].add(target)
            adj[target].add(name)

def component(start):
    seen, stack = set(), [start]
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in by_name:
            continue
        seen.add(cur)
        stack.extend(adj.get(cur, ()))
    return sorted(seen, key=lambda k: order.get(k, 0))

rev_anchors = [
    n["name"] for n in nodes
    if isinstance(n, dict) and n.get("type") in ("ReverseServer", "ReverseClient") and n.get("name") in by_name
]

used = set()
rev_chains = []
for rname in rev_anchors:
    if rname in used:
        continue
    comp = component(rname)
    used.update(comp)
    rev_chains.append(comp)

if not rev_chains and by_name:
    all_names = sorted(by_name.keys(), key=lambda k: order.get(k, 0))
    used.update(all_names)
    rev_chains.append(all_names)

other_comps = []
for n in nodes:
    name = n.get("name") if isinstance(n, dict) else None
    if name and name in by_name and name not in used:
        comp = [k for k in component(name) if k not in used]
        if comp:
            used.update(comp)
            other_comps.append(comp)

def first_ip(val):
    s = str(val or "").strip()
    if not s:
        return ""
    if "://" in s:
        m = re.search(r"://(\[[^\]]+\]|[^/:]+)", s)
        if m:
            s = m.group(1)
    s = s.split("/", 1)[0].strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    try:
        ipaddress.ip_address(s)
        return s
    except Exception:
        pass
    m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s)
    return m.group(0) if m else ""

def net24(ip):
    parts = ip.split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else ""

_PRIV_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

def is_priv_ip(ip):
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIV_NETS)
    except Exception:
        return False

# Match TunDevice / IpOverrider carrier subgraphs to the reverse chain that uses their /24
chain_addrs = []
for comp in rev_chains:
    ips = set()
    for k in comp:
        st = by_name[k].get("settings") or {}
        for v in (st.get("address"),):
            ip = first_ip(v)
            if ip:
                ips.add(ip)
        for w in st.get("whitelist") or []:
            ip = first_ip(w)
            if ip:
                ips.add(ip)
    chain_addrs.append(ips)

orphans = []
for comp in other_comps:
    tun_nets = set()
    for k in comp:
        n = by_name[k]
        st = n.get("settings") or {}
        if n.get("type") == "TunDevice":
            ip = first_ip(st.get("device-ip"))
            if ip:
                tun_nets.add(net24(ip))
        elif n.get("type") == "IpOverrider":
            for side in ("up", "down"):
                sd = st.get(side) or {}
                for fld in ("source-ip", "dest-ip"):
                    ip = first_ip((sd.get(fld) or {}).get("ipv4"))
                    if is_priv_ip(ip):
                        tun_nets.add(net24(ip))
    matched = None
    if tun_nets:
        for idx, ips in enumerate(chain_addrs):
            if any(net24(ip) in tun_nets for ip in ips):
                matched = idx
                break
    if matched is not None:
        rev_chains[matched] = sorted(set(comp) | set(rev_chains[matched]), key=lambda k: order.get(k, 0))
    else:
        orphans.extend(comp)

def reaches(start, target_types):
    seen, cur = set(), start
    while cur and cur not in seen and cur in by_name:
        seen.add(cur)
        n = by_name[cur]
        if n.get("type") in target_types:
            return cur
        cur = n.get("next")
    return None

def terminal_from(start, target_types):
    seen, cur = set(), start
    while cur and cur not in seen and cur in by_name:
        seen.add(cur)
        n = by_name[cur]
        if n.get("type") in target_types and not n.get("next"):
            return cur
        if n.get("type") in target_types and n.get("next") not in by_name:
            return cur
        cur = n.get("next")
    return None

orphan_desc = []
for k in orphans:
    n = by_name[k]
    if n.get("type") == "TunDevice":
        st = n.get("settings") or {}
        orphan_desc.append(f"{k} ({st.get('device-name','tun')} {st.get('device-ip','')})".strip())
    else:
        orphan_desc.append(k)

STD_NAMES = {
    "carrier-in", "carrier-out", "carrier-swap", "carrier-addr", "carrier-tun",
    "ping-server", "ping-client", "carrier-enc", "peers_inbound", "udp_server", "udp_client",
    "udp_out", "enet_server", "enet_client", "gns_server", "gns_client", "rtmp_server",
    "rtmp_client", "reality-server", "reality-client", "enc-server", "enc-client",
    "dest-visitor", "reverse_server", "reverse_client", "bridge_reverse_side",
    "bridge_user_side", "users_inbound", "outbound_to_local_service",
    "bridge_local_side", "bridge_reverse_client_side", "tcp_to_entry",
    }

os.makedirs(outdir, exist_ok=True)
with open(os.path.join(outdir, "summary.env"), "w", encoding="utf-8") as sf:
    sf.write(f"CHAIN_COUNT={len(rev_chains)}\n")
    sf.write(f"ORPHAN_COUNT={len(orphans)}\n")
    sf.write(f"ORPHAN_DESC={shlex.quote(', '.join(orphan_desc))}\n")

for idx, comp in enumerate(rev_chains, 1):
    cnodes = [by_name[k] for k in comp]
    ctypes = {n.get("type") for n in cnodes}
    v_role = "exit" if "ReverseClient" in ctypes else "entry"
    v_kind, v_proto = "tcp", ""
    if "IpManipulator" in ctypes:
        v_kind = "raw"
        for n in cnodes:
            if n.get("type") == "IpManipulator":
                p = (n.get("settings") or {}).get("protoswap-tcp")
                if p is not None:
                    v_proto = str(p)
                break
    elif "Ping6Server" in ctypes or "Ping6Client" in ctypes:
        v_kind = "ping6"
        for n in cnodes:
            if n.get("type") in ("Ping6Server", "Ping6Client"):
                if (n.get("settings") or {}).get("mode") == "ipv6-in-ipv4":
                    v_kind = "ping6-6in4"
                break
    elif "PingServer" in ctypes or "PingClient" in ctypes:
        v_kind = "ping"
    elif ctypes & {"EnetServer", "EnetClient"}:
        v_kind = "enet"
    elif ctypes & {"GnsServer", "GnsClient"}:
        v_kind = "gns"
    elif ctypes & {"RtmpServer", "RtmpClient"}:
        v_kind = "rtmp"
    elif ctypes & {"UdpListener", "UdpConnector", "TcpOverUdpServer", "TcpOverUdpClient", "KcpServer", "KcpClient"}:
        v_kind = "udp"
    elif "RawSocket" in ctypes and "IpOverrider" in ctypes:
        v_kind = "raw"

    c_in = u_in = c_out = e_out = None
    if v_role == "entry":
        for k in comp:
            n = by_name[k]
            if n.get("type") in ("TcpListener", "UdpListener"):
                if reaches(k, {"ReverseServer"}):
                    c_in = n
                elif reaches(k, {"Bridge"}):
                    u_in = n
        if not c_in:
            for k in comp:
                n = by_name[k]
                if n.get("type") in ("TcpListener", "UdpListener") and n is not u_in:
                    c_in = n
                    break
    else:
        for k in comp:
            n = by_name[k]
            if n.get("type") == "ReverseClient":
                t = terminal_from(k, {"TcpConnector", "UdpConnector"})
                if t:
                    c_out = by_name[t]
            elif n.get("type") == "Bridge":
                nxt = n.get("next")
                if nxt in by_name and by_name[nxt].get("type") == "TcpConnector":
                    e_out = by_name[nxt]

    v_port = ""
    wl_peer = ""
    if c_in:
        st = c_in.get("settings") or {}
        if st.get("port") is not None:
            v_port = str(st["port"])
        wl = st.get("whitelist") or []
        if wl:
            wl_peer = first_ip(wl[0])
    elif c_out:
        st = c_out.get("settings") or {}
        if st.get("port") is not None:
            v_port = str(st["port"])

    v_users, v_users_addr = "", "127.0.0.1"
    if u_in:
        st = u_in.get("settings") or {}
        if st.get("port") is not None:
            v_users = str(st["port"])
        if st.get("address"):
            v_users_addr = str(st["address"])

    v_exit = ""
    if e_out:
        st = e_out.get("settings") or {}
        v_exit = f"{st.get('address', '127.0.0.1')}:{st.get('port', 21112)}"

    v_tun = v_net = v_mtu = v_opaque = ""
    for n in cnodes:
        st = n.get("settings") or {}
        if n.get("type") == "TunDevice" and not v_tun:
            v_tun = str(st.get("device-name") or "")
            dip = first_ip(st.get("device-ip"))
            if dip:
                v_net = net24(dip)
            if st.get("device-mtu") is not None:
                v_mtu = str(st["device-mtu"])
        elif n.get("type") == "RawSocket" and not v_opaque:
            if st.get("opaque-flow-mode"):
                v_opaque = str(st["opaque-flow-mode"])

    def read_overrider():
        p_out = ds_out = ""
        for n in cnodes:
            if n.get("type") == "IpOverrider":
                st = n.get("settings") or {}
                up = st.get("up") or {}
                down = st.get("down") or {}
                up_dst = first_ip((up.get("dest-ip") or {}).get("ipv4"))
                up_src = first_ip((up.get("source-ip") or {}).get("ipv4"))
                dn_dst = first_ip((down.get("dest-ip") or {}).get("ipv4"))
                dn_src = first_ip((down.get("source-ip") or {}).get("ipv4"))
                if v_net and net24(dn_dst) == v_net and net24(up_dst) != v_net:
                    p_out, ds_out = up_dst, up_src
                elif v_net and net24(up_dst) == v_net and net24(dn_dst) != v_net:
                    p_out, ds_out = dn_dst, dn_src
                elif is_priv_ip(dn_dst) and not is_priv_ip(up_dst):
                    p_out, ds_out = up_dst, up_src
                else:
                    p_out, ds_out = dn_dst, dn_src
                break
        return p_out, ds_out

    v_peer = v_down_src = v_cap = v_lip = ""
    if v_kind == "raw":
        v_peer, v_down_src = read_overrider()
        for n in cnodes:
            if n.get("type") == "RawSocket":
                st = n.get("settings") or {}
                v_cap = first_ip(st.get("capture-ip") or (st.get("capture-ips") or [""])[0])
                break
    elif v_kind in ("ping", "ping6", "ping6-6in4"):
        for n in cnodes:
            if n.get("type") in ("PingServer", "PingClient"):
                st = n.get("settings") or {}
                v_peer = first_ip(st.get("peer-ipv4"))
                v_lip = first_ip(st.get("local-ipv4"))
                break
        if not v_peer or not v_lip:
            op, os_ip = read_overrider()
            if not v_peer:
                v_peer = op
            if not v_lip:
                v_lip = os_ip
        for n in cnodes:
            if n.get("type") == "RawSocket":
                st = n.get("settings") or {}
                v_cap = first_ip(st.get("capture-ip") or (st.get("capture-ips") or [""])[0])
                break
    else:
        if v_role == "entry":
            v_peer = wl_peer
        elif c_out:
            v_peer = first_ip((c_out.get("settings") or {}).get("address"))

    v_real = "on" if ("RealityServer" in ctypes or "RealityClient" in ctypes) else "off"
    v_enc = "off"
    v_pkt_enc = "off"
    v_pass = v_sni = v_cover = ""
    for n in cnodes:
        st = n.get("settings") or {}
        if n.get("type") in ("EncryptionServer", "EncryptionClient"):
            if st.get("packet-mode") is True:
                v_pkt_enc = "on"
            else:
                v_enc = "on"
        if n.get("type") in ("RealityServer", "RealityClient", "EncryptionServer", "EncryptionClient"):
            if st.get("password") and not v_pass:
                v_pass = str(st["password"])
        if n.get("type") == "RealityClient" and st.get("sni"):
            v_sni = str(st["sni"])
        if n.get("type") == "RealityServer":
            dname = st.get("destination")
            if dname in by_name:
                dst = by_name[dname].get("settings") or {}
                if dst.get("address") and dst.get("port"):
                    v_cover = f"{dst['address']}:{dst['port']}"

    reasons = []
    if any(k not in STD_NAMES for k in comp):
        reasons.append("custom node names")
    for n in cnodes:
        if n.get("type") in ("ReverseServer", "ReverseClient"):
            st = n.get("settings") or {}
            if "reverse-secret" in st or "reverse-secret-length" in st:
                reasons.append("reverse-secret")
                break
    if v_role == "entry" and v_users_addr and v_users_addr != "127.0.0.1":
        reasons.append(f"users on {v_users_addr}:{v_users}")
    if v_kind in ("tcp", "udp", "enet", "gns", "rtmp") and is_priv_ip(v_peer):
        reasons.append(f"private/tun peer {v_peer}")
    if v_tun and not re.match(r"^wwesp[0-9]$", v_tun):
        reasons.append(f"tun {v_tun}")

    v_handbuilt = 1 if (reasons or len(rev_chains) > 1 or orphans) else 0
    v_reasons = ", ".join(reasons) if reasons else ("multi-chain split" if len(rev_chains) > 1 else "standard")

    out_doc = dict(doc)
    out_doc["nodes"] = cnodes
    with open(os.path.join(outdir, f"chain-{idx}.nodes.json"), "w", encoding="utf-8") as nf:
        json.dump(out_doc, nf, indent=2)
        nf.write("\n")

    env_path = os.path.join(outdir, f"chain-{idx}.env")
    with open(env_path, "w", encoding="utf-8") as ef:
        for k, val in (
            ("v_role", v_role),
            ("v_kind", v_kind),
            ("v_proto", v_proto),
            ("v_port", v_port),
            ("v_users", v_users),
            ("v_users_addr", v_users_addr),
            ("v_exit", v_exit),
            ("v_peer", v_peer),
            ("v_down_src", v_down_src),
            ("v_cap", v_cap),
            ("v_lip", v_lip),
            ("v_real", v_real),
            ("v_enc", v_enc),
            ("v_pkt_enc", v_pkt_enc),
            ("v_pass", v_pass),
            ("v_sni", v_sni),
            ("v_cover", v_cover),
            ("v_tun", v_tun),
            ("v_net", v_net),
            ("v_mtu", v_mtu),
            ("v_opaque", v_opaque),
            ("v_handbuilt", str(v_handbuilt)),
            ("v_reasons", v_reasons),
        ):
            ef.write(f"{k}={shlex.quote(str(val))}\n")
PY
}

# Direct tunnels (no ReverseServer/ReverseClient) cannot be modeled here; reject before analysis.
has_reverse_nodes() { grep -qE '"Reverse(Server|Client)"' "$1"; }

# Keep $BIN when other managed tunnels already depend on it so adoption never downgrades them.
adopt_keeps_bin() {   # the unmanaged unit's binary path (may be empty)
  [ -n "$1" ] && [ -x "$BIN" ] || return 1
  if cmp -s "$1" "$BIN"; then return 1; fi
  [ -n "$(tunnels_list)" ]
}

adopt_foreign() {
  local units=() u wd f s i=1 n pick stage="$BASE/.adopt-staging"
  local was_active=0 was_enabled=0 state_label v_bin any_handbuilt=0
  local CHAIN_COUNT=0 ORPHAN_COUNT=0 ORPHAN_DESC=""
  local v_role v_kind v_proto v_port v_users v_users_addr v_exit v_peer v_down_src v_cap
  local v_ssrc v_sdst v_lip v_cover v_sni v_tun v_net v_mtu="" v_opaque="" v_real v_enc v_pkt_enc v_pass v_idx
  local v_handbuilt v_reasons cand sfx name dropin
  local -a names=() created_units=() created_dirs=() created_dropins=() asked_sni=() seen_tuns=() seen_nets=()

  while IFS= read -r u; do units+=("$u"); done < <(foreign_units 2>/dev/null || true)
  n=${#units[@]}
  if [ "$n" -eq 0 ]; then say "no unmanaged waterwall unit on this box"; return 1; fi
  if [ "$n" -eq 1 ]; then
    u=${units[0]}
  else
    say ""
    say "unmanaged waterwall units on this box:"
    for u in "${units[@]}"; do
      if systemctl is-active --quiet "$u" 2>/dev/null; then
        say "  $i) $u (${C_GR}active${C_RST})"
      else
        say "  $i) $u (inactive)"
      fi
      i=$((i + 1))
    done
    pick=$(ask "Adopt which unit? (number)" "1")
    case "$pick" in ''|0*|*[!0-9]*) die "not a number: $pick" ;; esac
    if [ "$pick" -lt 1 ] || [ "$pick" -gt "$n" ]; then die "no unit $pick"; fi
    u=${units[$((pick - 1))]}
  fi

  if systemctl is-active --quiet "$u" 2>/dev/null; then was_active=1; fi
  if systemctl is-enabled --quiet "$u" 2>/dev/null; then was_enabled=1; fi
  if [ "$was_active" = 1 ]; then
    state_label="${C_GR}active (running)${C_RST}"
  else
    state_label="inactive (stopped)"
  fi

  wd=$(systemctl show -p WorkingDirectory --value "$u" 2>/dev/null) || wd=""
  f=$wd/nodes.json
  if [ ! -f "$f" ]; then say "no nodes.json under $wd for $u"; return 1; fi
  if [ ! -f "$wd/core.json" ]; then say "no core.json under $wd for $u"; return 1; fi
  if ! has_reverse_nodes "$f"; then
    die "$f has no ReverseServer or ReverseClient node, so it is a direct tunnel (listener -> ... -> connector). This installer manages reverse pairs only and cannot adopt it; $u is left running untouched."
  fi

  v_bin=$(systemctl show -p ExecStart --value "$u" 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -1) || v_bin=""
  if [ -z "$v_bin" ] || [ ! -x "$v_bin" ]; then v_bin=""; fi

  rm -rf "$stage"
  mkdir -p "$stage"
  command -v python3 >/dev/null 2>&1 || { rm -rf "$stage"; die "python3 is required to adopt an unmanaged tunnel"; }
  adopt_analyze_py "$f" "$stage" || { rm -rf "$stage"; die "could not parse $f as JSON"; }
  # shellcheck source=/dev/null
  . "$stage/summary.env"
  if [ "$CHAIN_COUNT" -eq 0 ]; then
    rm -rf "$stage"
    die "no tunnel chain found in $f"
  fi

  say ""
  say "unmanaged install: $u in $wd"
  say "  state    $state_label (will be inherited by adopted tunnel(s))"
  say "  binary   ${v_bin:-unknown}"
  say "  chains   $CHAIN_COUNT reverse chain(s) found in $f"
  if [ "$ORPHAN_COUNT" -gt 0 ]; then
    any_handbuilt=1
    say "  orphans  ${C_YE}$ORPHAN_COUNT unreferenced node(s) in $f${C_RST}: $ORPHAN_DESC"
    say "           (not connected to any reverse chain; omitted from adopted tunnels, original $f kept intact)"
  fi
  if [ -d "$UNITDIR/$u.d" ]; then
    for dropin in "$UNITDIR/$u.d"/*.conf; do
      [ -f "$dropin" ] || continue
      any_handbuilt=1
      say "  drop-in  $(basename "$dropin") (will be copied to adopted unit(s))"
    done
  fi

  for i in $(seq 1 "$CHAIN_COUNT"); do
    # shellcheck source=/dev/null
    . "$stage/chain-$i.env"
    v_ssrc=""; v_sdst=""
    if [ -n "$v_down_src" ]; then
      if ip -4 -o addr show 2>/dev/null | awk -v ip="$v_down_src/" 'index($4, ip) == 1 {f=1} END{exit !f}'; then v_lip=$v_down_src; else v_ssrc=$v_down_src; fi
    fi
    if [ -n "$v_cap" ] && [ "$v_cap" != "$v_peer" ]; then v_sdst=$v_cap; fi
    if [ "$v_handbuilt" = 1 ]; then any_handbuilt=1; fi

    say ""
    if [ "$v_handbuilt" = 1 ]; then
      say "  chain $i of $CHAIN_COUNT: ${C_YE}hand-built${C_RST} ($v_reasons)"
    else
      say "  chain $i of $CHAIN_COUNT: installer-standard"
    fi
    say "    role     $v_role        carrier  $v_kind${v_proto:+ proto-$v_proto}"
    say "    peer     ${v_peer:-?}   port     ${v_port:-?}"
    if [ "$v_kind" = raw ] || [ -n "$v_ssrc" ] || [ -n "$v_sdst" ]; then
      say "    spoof    source ${v_ssrc:-none}   peer-source ${v_sdst:-none}"
    fi
    if [ "$v_role" = entry ]; then
      say "    users    ${v_users_addr:-127.0.0.1}:${v_users:-?}${v_cover:+   cover    $v_cover}"
    else
      say "    exit     ${v_exit:-127.0.0.1:21112 (not detected, defaulting)}${v_sni:+   sni      $v_sni}"
    fi
    say "    layers   reality $v_real   encrypt $v_enc$([ "${v_pkt_enc:-off}" = on ] && echo "   pkt-encrypt on")"
    if [ -n "$v_tun" ] || [ -n "$v_net" ]; then
      say "    tun      ${v_tun:-none} ${v_net}"
    fi
    if [ -z "$v_peer" ] || [ -z "$v_port" ]; then
      rm -rf "$stage"
      die "chain $i: could not read the peer or the carrier port from $f; add this tunnel by hand"
    fi
    if is_tun_kind "$v_kind"; then
      if [ -n "$v_tun" ]; then
        if grep -qs "^tun=$v_tun\$" "$BASE"/*/install.conf 2>/dev/null || [[ " ${seen_tuns[*]} " == *" $v_tun "* ]]; then
          rm -rf "$stage"
          die "chain $i: tun device $v_tun is already claimed by another tunnel here"
        fi
        seen_tuns+=("$v_tun")
      fi
      if [ -n "$v_net" ]; then
        if tunnel_uses_net "$v_net" "" || [[ " ${seen_nets[*]} " == *" $v_net "* ]]; then
          rm -rf "$stage"
          die "chain $i: TUN subnet $v_net.0/24 is already used by another tunnel here"
        fi
        seen_nets+=("$v_net")
      fi
    fi
    asked_sni[i]=""
    if [ "$v_role" = entry ] && [ "$v_real" = on ] && [ -n "$v_cover" ]; then
      adopt_cover_check "$v_cover" "$v_sni"
      asked_sni[i]=$ASKED_SNI
    fi
  done

  if [ "$any_handbuilt" = 1 ]; then
    say ""
    say "  ${C_CY}note${C_RST}: hand-built node settings (custom node names, reverse-secret, bind addresses)"
    say "        are preserved verbatim in each adopted nodes.json."
    s=$(ask "Proceed with adopting these findings from $u? (y/N)" "n")
    case "$s" in y|Y|yes|YES) ;; *) rm -rf "$stage"; say "nothing changed."; return 0 ;; esac
  fi

  say ""
  for i in $(seq 1 "$CHAIN_COUNT"); do
    # shellcheck source=/dev/null
    . "$stage/chain-$i.env"
    local psfx
    psfx=$(peer_slug_suffix "$v_peer")
    cand="$v_role-$psfx"
    sfx=2
    while slug_taken "$cand" || [[ " ${names[*]} " == *" $cand "* ]]; do
      cand="$v_role-$psfx-$sfx"
      sfx=$((sfx + 1))
    done
    if [ "$CHAIN_COUNT" -gt 1 ]; then
      name=$(ask "Tunnel name for chain $i ($v_role, peer $v_peer:$v_port)" "$cand")
    else
      name=$(ask "Tunnel name for the adoption" "$cand")
    fi
    valid_slug "$name" || { rm -rf "$stage"; die "tunnel name must be a-z, 0-9 and '-', at most 15 chars: $name"; }
    if [ -e "$BASE/$name" ]; then rm -rf "$stage"; die "$BASE/$name already exists"; fi
    if [[ " ${names[*]} " == *" $name "* ]]; then rm -rf "$stage"; die "duplicate tunnel name: $name"; fi
    names+=("$name")
  done

  local keep_bin=0
  if adopt_keeps_bin "$v_bin"; then
    keep_bin=1
    say "  ${C_YE}binary${C_RST}   $u runs $v_bin ($(bin_version "$v_bin" | grep . || echo "version unknown")), but the managed"
    say "           tunnels here share $BIN ($(bin_version "$BIN" | grep . || echo "version unknown")). $BIN is kept: the adopted"
    say "           tunnel(s) will run it, and a running unit that does not start on it is rolled back."
  fi
  if [ "$was_active" = 1 ]; then
    s=$(ask "Take over $u as ${names[*]} (inheriting state: active)? stops $u briefly (y/N)" "n")
  else
    s=$(ask "Take over $u as ${names[*]} (inheriting state: inactive/stopped)? (y/N)" "n")
  fi
  case "$s" in y|Y|yes|YES) ;; *) rm -rf "$stage"; say "nothing changed."; return 0 ;; esac

  if [ -n "$v_bin" ] && [ "$keep_bin" = 0 ] && ! cmp -s "$v_bin" "$BIN"; then
    replace_bin "$v_bin" || { rm -rf "$stage"; die "could not install $v_bin as $BIN; nothing changed"; }
  fi
  if [ ! -x "$BIN" ]; then
    local bsrc
    bsrc=$(resolve_binary)
    replace_bin "$bsrc" || { rm -rf "$stage"; die "could not install the binary as $BIN; nothing changed"; }
    rm -rf "$BASE/.staging"
  fi
  printf '%s\n' "$(unit_file)" > "$TEMPLATE"
  chmod 644 "$TEMPLATE"
  chmod 700 "$BASE"
  install_watchdog
  bin_sha=$(sha256sum "$BIN" 2>/dev/null | cut -d' ' -f1) || bin_sha=""
  local bver=""
  bver=$(bin_version "$BIN")
  if [ -n "$bver" ]; then
    installed_ww_version="v$bver"
  elif bin_recorded_current; then
    installed_ww_version="$WW_VERSION"
  else
    installed_ww_version="adopted"
  fi

  for i in $(seq 1 "$CHAIN_COUNT"); do
    # shellcheck source=/dev/null
    . "$stage/chain-$i.env"
    name=${names[$((i - 1))]}
    v_ssrc=""; v_sdst=""
    if [ -n "$v_down_src" ]; then
      if ip -4 -o addr show 2>/dev/null | awk -v ip="$v_down_src/" 'index($4, ip) == 1 {f=1} END{exit !f}'; then v_lip=$v_down_src; else v_ssrc=$v_down_src; fi
    fi
    if [ -n "$v_cap" ] && [ "$v_cap" != "$v_peer" ]; then v_sdst=$v_cap; fi
    if [ -z "$v_lip" ]; then v_lip=$(peer="$v_peer" detect_peer_local_ip); fi

    v_idx=""
    case "$v_tun" in wwesp[0-9]) v_idx=${v_tun#wwesp} ;; esac
    if [ -n "$v_idx" ] && grep -qs "^index=$v_idx\$" "$BASE"/*/install.conf 2>/dev/null; then
      v_idx=""
    fi

    mkdir -p "$BASE/$name"
    chmod 700 "$BASE/$name"
    if [ "$CHAIN_COUNT" -eq 1 ] && [ "$ORPHAN_COUNT" -eq 0 ]; then
      cp -f "$f" "$BASE/$name/nodes.json"
    else
      cp -f "$stage/chain-$i.nodes.json" "$BASE/$name/nodes.json"
    fi
    # the adopted copy runs on the shared binary; a 1.5.4+ one refuses the old udp node names,
    # and a 1.6.0+ one refuses bypass-conntrack / legacy Ping* inline fields
    local migrated_ping=0
    if ver_ge "${bver:-0}" 1.5.4 && udp_rename_upgrade "$BASE/$name/nodes.json"; then
      say "  $name: udp nodes renamed to KcpClient/KcpServer for the $bver binary (the original $f is untouched)"
    fi
    if ver_ge "${bver:-0}" 1.6.0 && ping_v16_upgrade "$BASE/$name/nodes.json"; then
      migrated_ping=1
      say "  $name: ping/raw nodes updated for the $bver binary (IpOverrider schema; the original $f is untouched)"
    fi
    if [ -f "$wd/core.json" ]; then cp -f "$wd/core.json" "$BASE/$name/core.json"; fi

    SLUG=$name; DIR=$BASE/$name; UNIT="waterwall@$name.service"
    role=$v_role; peer=$v_peer; port=$v_port; kind=$v_kind; proto=$v_proto
    ssrc=$v_ssrc; sdst=$v_sdst; pass=$v_pass; local_ip=$v_lip
    if is_tun_kind; then
      INDEX=${v_idx:-$(next_index)}; TUN=${v_tun:-wwesp$INDEX}
      if is_ping_kind; then NET=${v_net:-$(ping_net)}; else NET=${v_net:-172.31.$((90 + INDEX))}; fi
    else
      INDEX=""; TUN=""; NET=""
    fi
    users_port=${v_users:-21112}; users_addr=${v_users_addr:-127.0.0.1}; exit_target=${v_exit:-127.0.0.1:21112}
    cover=${v_cover:-${WW_COVER:-}}; sni=${asked_sni[i]:-${v_sni:-${WW_SNI:-}}}
    reality=$v_real; encrypt=$v_enc; pkt_encrypt=${v_pkt_enc:-off}; opaque=$v_opaque
    [ "$migrated_ping" != 1 ] || [ "$opaque" != auto ] || opaque=peer
    workers=$(sed -n 's/.*"workers": *\([0-9][0-9]*\).*/\1/p' "$wd/core.json" 2>/dev/null | head -1 || true)
    if [ -n "$v_mtu" ]; then
      MTU=$v_mtu
    elif is_udp_kind && [ -f "$wd/core.json" ]; then
      MTU=$(grep -oE '"mtu": *[0-9]+' "$wd/core.json" 2>/dev/null | head -1 | grep -oE '[0-9]+$' || true)
      MTU=${MTU:-1380}
    else
      MTU=$(default_mtu)
    fi

    mkdir -p "$UNITDIR/waterwall@$name.service.d"
    chmod 755 "$UNITDIR/waterwall@$name.service.d"
    if [ -d "$UNITDIR/$u.d" ]; then
      for dropin in "$UNITDIR/$u.d"/*.conf; do
        [ -f "$dropin" ] || continue
        [ "$(basename "$dropin")" = "tun.conf" ] && continue
        cp -f "$dropin" "$UNITDIR/waterwall@$name.service.d/"
        # Rewrite old unit references in copied drop-ins to the adopted unit and strip manual ip link delete.
        sed -i -e "s/${u//./\.}/waterwall@$name.service/g" \
               -e '/^ExecStartPre=.*ip link delete/d' \
          "$UNITDIR/waterwall@$name.service.d/$(basename "$dropin")"
        if ! grep -qE '^[[:space:]]*[^[#;[:space:]]' "$UNITDIR/waterwall@$name.service.d/$(basename "$dropin")"; then
          rm -f "$UNITDIR/waterwall@$name.service.d/$(basename "$dropin")"
        else
          chmod 644 "$UNITDIR/waterwall@$name.service.d/$(basename "$dropin")"
        fi
      done
    fi
    if is_tun_kind; then
      printf '%s\n' "$(dropin_file)" > "$UNITDIR/waterwall@$name.service.d/tun.conf"
      chmod 644 "$UNITDIR/waterwall@$name.service.d/tun.conf"
    else
      rmdir "$UNITDIR/waterwall@$name.service.d" 2>/dev/null || true
    fi
    : > "$BASE/$name/no-watchdog"
    write_state

    created_units+=("$UNIT")
    created_dirs+=("$BASE/$name")
    created_dropins+=("$UNITDIR/waterwall@$name.service.d")
  done
  rm -rf "$stage"

  systemctl disable --now "$u" >/dev/null 2>&1 || true
  systemctl daemon-reload

  if [ "$was_active" = 1 ]; then
    for UNIT in "${created_units[@]}"; do
      systemctl enable --quiet "$UNIT" 2>/dev/null || true
      systemctl restart "$UNIT" || true
    done
    local failed_unit=""
    for UNIT in "${created_units[@]}"; do
      if ! unit_stable "$UNIT"; then
        failed_unit=$UNIT
        break
      fi
    done
    if [ -z "$failed_unit" ]; then
      for name in "${names[@]}"; do
        systemctl enable --quiet "waterwall-watchdog@$name.timer" 2>/dev/null || true
        systemctl start "waterwall-watchdog@$name.timer" 2>/dev/null || true
      done
      say "${C_GR}adopted${C_RST} $u as ${names[*]} (state: active, configs in $BASE)"
      say "the old unit file is untouched: systemctl enable --now $u restores it"
    else
      say "${C_RE}$failed_unit did not start${C_RST}; rolling back and re-enabling $u"
      for name in "${names[@]}"; do
        systemctl disable --now "waterwall-watchdog@$name.timer" >/dev/null 2>&1 || true
      done
      for UNIT in "${created_units[@]}"; do
        systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
      done
      rm -rf "${created_dropins[@]}" "${created_dirs[@]}"
      systemctl daemon-reload
      systemctl enable --now "$u" >/dev/null 2>&1 || true
      die "adoption rolled back"
    fi
  else
    if [ "$was_enabled" = 1 ]; then
      for UNIT in "${created_units[@]}"; do
        systemctl enable --quiet "$UNIT" 2>/dev/null || true
      done
      for name in "${names[@]}"; do
        systemctl enable --quiet "waterwall-watchdog@$name.timer" 2>/dev/null || true
      done
    fi
    say "${C_GR}adopted${C_RST} $u as ${names[*]} (state: inactive, left stopped as before)"
    say "the old unit file is untouched: systemctl enable --now $u restores it"
  fi
}

# Main

main() {
  local interactive=0
  if [ "$#" -eq 0 ]; then interactive=1; fi
  parse_args "$@"

  # read-only: sends a few pings, writes nothing
  if [ "$do_probe" = 1 ]; then
    probe_mtu_cmd
    exit $?
  fi
  # the check opens one TLS connection to the cover and writes nothing; on a terminal it
  # can offer to change a bad cover, which checks for root and takes the lock itself
  if [ "$do_cover" = 1 ]; then
    cover_check_cmd
    exit $?
  fi
  if [ "$dry" != 1 ] && [ "$(id -u)" != 0 ]; then die "must run as root"; fi
  # read-only views must not be blocked by a session someone left open, and the
  # menu takes the lock per action (menu_do), so an idle menu blocks nobody
  if [ "$dry" != 1 ] && [ "$do_status" != 1 ] && [ "$interactive" != 1 ]; then
    take_lock
  fi
  if [ -n "$set_mtu" ]; then
    [ -n "$slug" ] || die "--set-mtu needs --name TUNNEL"
    apply_mtu "$slug" "$set_mtu"
    exit $?
  fi
  if [ "$do_set_ip" = 1 ]; then
    [ -n "$slug" ] || die "--set-ip needs --name TUNNEL"
    if [ -z "$peer" ] && [ -z "$local_ip" ] && [ -z "$ssrc" ] && [ -z "$sdst" ]; then
      die "--set-ip needs at least one of --peer, --local-ip, --spoof-src or --spoof-dst"
    fi
    apply_ips "$slug" "$peer" "$local_ip" "$ssrc" "$sdst"
    exit $?
  fi
  if [ "$do_prune" = 1 ]; then
    if [ "$dry" = 1 ]; then die "--prune-logs changes files; drop --dry-run"; fi
    prune_logs
    exit $?
  fi
  if [ "$do_upgrade" = 1 ]; then
    upgrade_configs
    exit $?
  fi
  if [ "$do_status" = 1 ]; then
    live_dashboard 1
    exit 0
  fi
  if [ "$interactive" = 1 ] && [ "$dry" != 1 ]; then
    menu_loop
    exit 0
  fi
  run_flow
}

main "$@"
