#!/usr/bin/env bash
# selftest.sh - what a change has to survive before it is published.
# Runs anywhere bash does; python is used when available for the deeper checks.
#   bash -n, shellcheck (if installed), a dry-run matrix over both roles and every
#   carrier, the adoption analyzer against fixtures, and a static scan for
#   identifiers cut short (the 665a08b class of bug).
set -uo pipefail
cd "$(dirname "$0")" || exit 1
# the installer has no default cover site; the tests supply one
export WW_SNI=cover.example.com WW_COVER=192.0.2.85:443

# a working interpreter: on Windows the "python3" alias can exist and still fail
PY=""
if python3 -c "import sys" >/dev/null 2>&1; then PY=$(command -v python3)
elif python -c "import sys" >/dev/null 2>&1; then PY=$(command -v python)
fi

fail=0
ok()   { printf '  ok    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; fail=1; }
skip() { printf '  skip  %s\n' "$*"; }

printf 'syntax\n'
if bash -n ww-install.sh; then ok "bash -n"; else bad "bash -n"; fi

printf 'lint\n'
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -s bash ww-install.sh selftest.sh; then ok "shellcheck"; else bad "shellcheck"; fi
else
  skip "shellcheck not installed"
fi

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t wwtest.XXXXXX) || { echo "no temp dir" >&2; exit 1; }
trap 'rm -rf "$tmp"' EXIT

# on Windows Git Bash, "python3" may be the Microsoft Store stub while $PY works
if [ -n "$PY" ] && ! python3 -c pass >/dev/null 2>&1; then
  mkdir -p "$tmp/pybin"
  printf '#!/bin/sh\nexec "%s" "$@"\n' "$PY" > "$tmp/pybin/python3"
  chmod +x "$tmp/pybin/python3"
  PATH="$tmp/pybin:$PATH"
fi

printf 'dry-run matrix\n'
for role in entry exit; do
  for carrier in tcp udp enet gns rtmp esp ping ping6 ping6-6in4 99; do
    extra=()
    case "$carrier" in
      esp|99) extra=(--local-ip 198.51.100.7 --spoof-src 192.0.2.25 --spoof-dst 192.0.2.50) ;;
      ping|ping6|ping6-6in4) extra=(--local-ip 198.51.100.7 --reality off --encrypt off) ;;
      *)      extra=(--reality off --encrypt off) ;;
    esac
    out=$(bash ww-install.sh "$role" --carrier "$carrier" --peer 203.0.113.9 --port 4053 \
            --pass abc123 --name zz --dry-run "${extra[@]}" </dev/null 2>&1)
    rc=$?
    if [ "$rc" -ne 0 ]; then
      bad "$role/$carrier dry-run rc=$rc: $(printf '%s\n' "$out" | tail -n 1)"
      continue
    fi
    printf '%s\n' "$out" | awk '/core.json ---/{f=1;next} /^----- /{f=0} f' > "$tmp/$role-$carrier.core.json"
    printf '%s\n' "$out" | awk '/nodes.json ---/{f=1;next} /^----- /{f=0} f' > "$tmp/$role-$carrier.json"
    want_pat='"TcpListener"\|"TcpConnector"'
    case "$carrier" in
      udp)        want_pat='"KcpServer"\|"KcpClient"' ;;
      enet)       want_pat='"EnetServer"\|"EnetClient"' ;;
      gns)        want_pat='"GnsServer"\|"GnsClient"' ;;
      rtmp)       want_pat='"RtmpServer"\|"RtmpClient"' ;;
      esp)        want_pat='"protoswap-tcp": 50' ;;
      99)         want_pat='"protoswap-tcp": 99' ;;
      ping)       want_pat='"PingServer"\|"PingClient"' ;;
      ping6|ping6-6in4) want_pat='"Ping6Server"\|"Ping6Client"' ;;
    esac
    if ! grep -q "$want_pat" "$tmp/$role-$carrier.json"; then
      bad "$role/$carrier missing expected carrier node ($want_pat)"
      continue
    fi
    # raw carriers capture only their own protocol (1.5.3), never via the old deny list
    cap_want=""
    case "$carrier" in esp) cap_want=50 ;; 99) cap_want=99 ;; ping) cap_want=1 ;; ping6) cap_want=58 ;; ping6-6in4) cap_want=41 ;; esac
    if [ -n "$cap_want" ]; then
      if ! grep -q "\"capture-protocols\": \[$cap_want\]" "$tmp/$role-$carrier.json" ||
         grep -q 'dont-capture-protocols' "$tmp/$role-$carrier.json"; then
        bad "$role/$carrier RawSocket does not capture only protocol $cap_want"
        continue
      fi
    fi
    if [ -n "$PY" ]; then
      if "$PY" -c 'import json,sys
d=json.load(open(sys.argv[1]))
c=json.load(open(sys.argv[2]))
assert d["nodes"]
for k in ("core","internal","network","dns"):
    assert c["log"][k]["file"] == "" and c["log"][k]["console"] is True
' "$tmp/$role-$carrier.json" "$tmp/$role-$carrier.core.json" 2>/dev/null; then
        ok "$role/$carrier"
      else
        bad "$role/$carrier nodes.json or core.json invalid"
      fi
    else
      if grep -q '"nodes"' "$tmp/$role-$carrier.json"; then ok "$role/$carrier (not validated)"; else bad "$role/$carrier"; fi
    fi
    # a truncated default literal is invisible to every other check
    if [ "$role" = entry ] && [ "$carrier" = esp ]; then
      if printf '%s\n' "$out" | grep -q 'sni=cover\.example\.com '; then ok "default sni"; else bad "default sni is not cover.example.com"; fi
    fi
  done
done

printf 'upgrade preview, --only, guard, duplicates\n'
fx="$tmp/fx"
mkdir -p "$fx/base/alpha" "$fx/base/beta" "$fx/base/gamma" "$fx/base/hubby" "$fx/base/rv" "$fx/units/waterwall@alpha.service.d"
printf 'role=entry\ncarrier=tcp\nreality=on\ncover=127.0.0.1:1\nsni=cover.test\nworkers=1\nww_version=v1.5.3\nbin_sha=x\n' > "$fx/base/rv/install.conf"
printf '{"name":"t","nodes":[{"name":"x","type":"TcpListener","settings":{}}]}\n' > "$fx/base/rv/nodes.json"
printf '{"misc":{"workers":1,"try-enabling-bbr":false},"log":{"path":"log/"}}\n' > "$fx/base/rv/core.json"
printf '{"name":"h","nodes":[{"name":"a","type":"TcpListener","settings":{}}]}\n' > "$fx/base/hubby/nodes.json"   # a hand-made instance: no install.conf
printf '#!/bin/sh\necho "Waterwall version 1.5.2"\n' > "$fx/fakebin"; chmod +x "$fx/fakebin"
for n in alpha beta; do
  printf 'role=entry\ncarrier=raw\ntun=wwesp0\nnet=172.31.90\nworkers=2\nww_version=v1.5.2\nbin_sha=x\n' > "$fx/base/$n/install.conf"
  printf '{"name":"t","nodes":[{"name":"carrier-in","type":"RawSocket","settings":{"capture-ip":"1.2.3.4","dont-capture-protocols": [6, 17] },"next":"s"},{"name":"s","type":"IpManipulator","settings":{"protoswap-tcp": 50}}]}\n' > "$fx/base/$n/nodes.json"
  printf '{"misc":{"workers":2,"try-enabling-bbr":false},"log":{"path":"log/"}}\n' > "$fx/base/$n/core.json"
done
printf 'role=entry\ncarrier=udp\nworkers=2\nww_version=v1.5.3\nbin_sha=x\n' > "$fx/base/gamma/install.conf"
printf '{"name":"t","nodes":[{"name":"udp_server","type":"TcpOverUdpServer","settings":{}},{"name":"x","type":"UdpListener","settings":{}}]}\n' > "$fx/base/gamma/nodes.json"
printf '{"misc":{"workers":2,"mtu":1380,"try-enabling-bbr":false},"log":{"path":"log/"}}\n' > "$fx/base/gamma/core.json"
printf '[Service]\nExecStartPre=-/sbin/ip link delete wwesp0\n' > "$fx/units/waterwall@alpha.service.d/tun.conf"
sum_before=$(cat "$fx"/base/*/* "$fx"/units/*/* | sha256sum)
pv=$(WW_BASE="$fx/base" WW_BIN="$fx/fakebin" WW_UNITDIR="$fx/units" bash ww-install.sh --upgrade --dry-run </dev/null 2>&1) || true
if printf '%s\n' "$pv" | grep -q 'alpha (not running): .*capture-protocols' && printf '%s\n' "$pv" | grep -q 'start guard'; then ok "preview lists capture-protocols and the guard"; else bad "upgrade preview does not list the planned changes"; fi
if [ "$(cat "$fx"/base/*/* "$fx"/units/*/* | sha256sum)" = "$sum_before" ]; then ok "preview writes nothing"; else bad "upgrade --dry-run modified files"; fi
if printf '%s\n' "$pv" | grep -q 'alpha and beta claim the same tun'; then ok "duplicate tunnels reported"; else bad "duplicate tunnels not reported"; fi
if WW_BASE="$fx/base" WW_BIN="$fx/fakebin" bash ww-install.sh --upgrade --dry-run --only nosuch </dev/null >/dev/null 2>&1; then
  bad "--only accepted a tunnel that does not exist"; else ok "--only rejects unknown names"; fi
po=$(WW_BASE="$fx/base" WW_BIN="$fx/fakebin" WW_UNITDIR="$fx/units" bash ww-install.sh --upgrade --dry-run --only alpha </dev/null 2>&1) || true
if printf '%s\n' "$po" | grep -q 'binary   : stays at 1.5.2' && ! printf '%s\n' "$po" | grep -q '^beta'; then ok "--only leaves the shared binary and other tunnels alone"; else bad "--only touched the binary or another tunnel"; fi
if printf '%s\n' "$po" | grep -q 'alpha (not running): .*capture-protocols'; then
  bad "--only without --swap-binary planned a 1.5.3-only change on a 1.5.2 binary"; else ok "capture settings wait for a 1.5.3 binary"; fi
ps_=$(WW_BASE="$fx/base" WW_BIN="$fx/fakebin" WW_UNITDIR="$fx/units" bash ww-install.sh --upgrade --dry-run --only alpha --swap-binary </dev/null 2>&1) || true
if printf '%s\n' "$ps_" | grep -q 'binary   : 1.5.2 -> v1.6.3' && printf '%s\n' "$ps_" | grep -q 'alpha (not running): .*capture-protocols'; then ok "--swap-binary plans the swap and what it unlocks"; else bad "--swap-binary preview"; fi

# an unmanaged instance sharing the binary is named in a swap preview, and only then
if printf '%s\n' "$ps_" | grep -q 'not managed here: .*waterwall@hubby' && ! printf '%s\n' "$po" | grep -q 'waterwall@hubby'; then
  ok "the upgrade preview names unmanaged units that share the binary, only when it would change"
else bad "shared-binary note: swap=[$(printf '%s' "$ps_" | grep 'not managed')] stay=[$(printf '%s' "$po" | grep 'not managed')]"; fi

# the upgrade reports the cover of entry-side Reality tunnels, report only, and only those in scope
if printf '%s\n' "$pv" | grep -q 'Reality covers (report only' && printf '%s\n' "$pv" | grep -q 'tunnel rv: cover 127.0.0.1:1  SNI cover.test' \
   && ! printf '%s\n' "$po" | grep -q 'Reality covers'; then
  ok "the upgrade preview reports Reality covers, only for the tunnels in scope"
else bad "upgrade cover report: all=[$(printf '%s' "$pv" | grep -i 'cover')] only=[$(printf '%s' "$po" | grep -i 'cover')]"; fi

# 1.5.4 renamed the udp nodes: the type follows the binary, the upgrade renames for a
# 1.5.4 binary only, and tunnels outside --only are renamed when the shared binary moves
pg=$(WW_BASE="$fx/base" WW_BIN="$fx/fakebin" WW_UNITDIR="$fx/units" bash ww-install.sh --upgrade --dry-run --only gamma --swap-binary </dev/null 2>&1) || true
pn=$(WW_BASE="$fx/base" WW_BIN="$fx/fakebin" WW_UNITDIR="$fx/units" bash ww-install.sh --upgrade --dry-run --only gamma </dev/null 2>&1) || true
if printf '%s\n' "$pg" | grep -q 'gamma (not running): .*TcpOverUdp\* -> Kcp\*' && ! printf '%s\n' "$pn" | grep -q 'TcpOverUdp\* -> Kcp'; then
  ok "upgrade preview renames udp nodes only when the swapped binary is 1.5.4"
else bad "udp rename preview: swap=[$(printf '%s' "$pg" | grep gamma)] noswap=[$(printf '%s' "$pn" | grep gamma)]"; fi
eval "$(sed -n '/^udp_rename_upgrade() {/,/^}/p' ww-install.sh)"
printf '{"nodes":[{"type":"TcpOverUdpServer"},{"type":"TcpOverUdpClient"}]}\n' > "$fx/ren.json"
cp "$fx/ren.json" "$fx/ren2.json"
if udp_rename_upgrade "$fx/ren.json" && grep -q '"KcpServer"' "$fx/ren.json" && grep -q '"KcpClient"' "$fx/ren.json" \
   && ! grep -q TcpOverUdp "$fx/ren.json" && ! udp_rename_upgrade "$fx/ren.json"; then ok "udp_rename_upgrade renames both nodes once"
else bad "udp_rename_upgrade"; fi
printf '#!/bin/sh\necho "Waterwall version 1.5.3"\n' > "$fx/fake153"; chmod +x "$fx/fake153"
u153=$(bash ww-install.sh entry --carrier udp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --dry-run --reality off --encrypt off --bin "$fx/fake153" </dev/null 2>&1) || true
u154=$(bash ww-install.sh entry --carrier udp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --dry-run --reality off --encrypt off </dev/null 2>&1) || true
if printf '%s\n' "$u153" | grep -q '"TcpOverUdpServer"' && ! printf '%s\n' "$u153" | grep -q '"Kcp' \
   && printf '%s\n' "$u154" | grep -q '"KcpServer"' && ! printf '%s\n' "$u154" | grep -q TcpOverUdp; then
  ok "udp node type follows the binary: TcpOverUdp* on 1.5.3, Kcp* on 1.5.4"
else bad "udp node naming per binary version"; fi


# the guard script itself, with systemctl stubbed
sed -n "/<<'GUARDEOF'/,/^GUARDEOF\$/p" ww-install.sh | sed '1d;$d' > "$fx/ww-guard"
mkdir -p "$fx/gbase/new" "$fx/gbase/live" "$fx/gbase/tcpone" "$fx/gbase/lone" "$fx/stub"
printf 'carrier=raw\ntun=wwesp0\nnet=172.31.90\n' > "$fx/gbase/new/install.conf"
printf 'carrier=raw\ntun=wwesp0\nnet=172.31.90\n' > "$fx/gbase/live/install.conf"
printf 'carrier=tcp\ntun=wwesp0\nnet=172.31.90\n' > "$fx/gbase/tcpone/install.conf"
printf 'carrier=raw\ntun=wwesp7\nnet=172.31.97\n' > "$fx/gbase/lone/install.conf"
cat > "$fx/stub/systemctl" <<'STUB'
#!/bin/sh
case "$1" in
  list-units) for u in $ACTIVE; do echo "waterwall@$u.service loaded active running x"; done ;;
  *) echo "$*" >> "$STOPLOG" ;;
esac
STUB
chmod +x "$fx/stub/systemctl"
guard() { ACTIVE="$2" STOPLOG="$fx/stop.log" WW_BASE="$fx/gbase" PATH="$fx/stub:$PATH" bash "$fx/ww-guard" "$1"; }
: > "$fx/stop.log"
if guard new "live new"; then bad "guard let a second claimant of wwesp0 start"; else ok "guard refuses a tun that a running tunnel holds"; fi
if grep -q 'stop waterwall@new' "$fx/stop.log"; then ok "guard stops the refused unit"; else bad "guard did not stop the refused unit"; fi
if guard live "live"; then ok "guard lets the running tunnel restart itself"; else bad "guard blocked a tunnel from restarting itself"; fi
if guard new "tcpone new"; then ok "guard ignores a tcp tunnel with the same index"; else bad "guard blocked on a non-raw tunnel"; fi
if guard tcpone "live"; then ok "guard ignores tcp tunnels"; else bad "guard blocked a tcp tunnel"; fi
if guard lone "live lone"; then ok "guard allows distinct tun and /24"; else bad "guard blocked a tunnel with its own tun and /24"; fi
if guard ghost "live"; then ok "guard fails open for an unknown tunnel"; else bad "guard did not fail open"; fi

# the drop-in refresh
eval "$(sed -n '/^GUARD_LINE=/p;/^refresh_dropin() {/,/^}/p' ww-install.sh)"
# shellcheck disable=SC2034  # read by the refresh_dropin definition eval-ed above
UNITDIR="$fx/units"
if refresh_dropin alpha && [ "$(grep -n ww-guard "$fx/units/waterwall@alpha.service.d/tun.conf" | cut -d: -f1)" = 2 ] \
   && [ "$(tail -n 1 "$fx/units/waterwall@alpha.service.d/tun.conf")" = 'ExecStartPre=-/sbin/ip link delete wwesp0' ]; then
  ok "existing drop-in gains the guard ahead of the tun delete"
else bad "refresh_dropin did not place the guard line"; fi
if refresh_dropin alpha; then bad "refresh_dropin is not idempotent"; else ok "refresh_dropin second run is a no-op"; fi
mkdir -p "$fx/units/waterwall@odd.service.d"; printf '[Service]\nEnvironment=X=1\n' > "$fx/units/waterwall@odd.service.d/tun.conf"
if refresh_dropin odd; then bad "refresh_dropin edited a drop-in it does not recognise"; else ok "unrecognised drop-in left alone"; fi


# the watchdog's restart policy, run for real with the clock, systemctl and ss stubbed:
# a restart loop on idle tunnels came from a cooldown that never held
printf 'watchdog restart policy\n'
mkdir -p "$fx/wstub" "$fx/wbase/w1" "$fx/wrun"
awk '/cat > \/usr\/local\/bin\/ww-watchdog <<.EOF./ {f=1; next} f && /^EOF$/ {exit} f' ww-install.sh \
  | sed "s#/etc/waterwall#$fx/wbase#g; s#/run/waterwall#$fx/wrun#g; s#/proc/net/nf_conntrack#$fx/conntrack#g; s#/sys/class/net#$fx/sysnet#g" > "$fx/ww-watchdog"
printf 'role=exit\ncarrier=tcp\npeer=203.0.113.9\nport=4053\nnet=172.31.90\ntun=wwesp0\n' > "$fx/wbase/w1/install.conf"
cat > "$fx/wstub/systemctl" <<'STUB'
#!/bin/sh
case "$1" in is-active) exit 0 ;; restart) echo restart >> "$WDLOG" ;; esac
STUB
cat > "$fx/wstub/date" <<'STUB'
#!/bin/sh
case "$*" in "+%s") echo "$(cat "$WDNOW")" ;; *) exec /bin/date "$@" ;; esac
STUB
printf '#!/bin/sh\nexit 0\n' > "$fx/wstub/ss"
chmod +x "$fx/wstub/systemctl" "$fx/wstub/date" "$fx/wstub/ss"
wd_run() {   # n runs, 20 s apart, tunnel never answers
  local _n
  for _n in $(seq 1 "$1"); do
    WDNOW_V=$(( $(cat "$fx/now") + 20 )); echo "$WDNOW_V" > "$fx/now"
    WDLOG="$fx/wd.log" WDNOW="$fx/now" PATH="$fx/wstub:$PATH" bash "$fx/ww-watchdog" w1 >/dev/null 2>&1 || true
  done
}
wd_reset() { rm -f "$fx"/wrun/* "$fx/wd.log" "$fx/wbase/w1/no-watchdog"; echo 1000000 > "$fx/now"; : > "$fx/wd.log"; }
wd_reset; wd_run 12
if [ "$(grep -c restart "$fx/wd.log")" = 0 ]; then ok "a tunnel that never looked healthy is not restarted"; else bad "watchdog restarted a never-healthy tunnel"; fi
wd_reset; : > "$fx/wrun/w1.everhealthy"; wd_run 12
if [ "$(grep -c restart "$fx/wd.log")" = 1 ]; then ok "a once-healthy tunnel is restarted once, then the 300 s cooldown holds"; else bad "watchdog restarts per 4 minutes: $(grep -c restart "$fx/wd.log") (want 1)"; fi
wd_run 20
if [ "$(grep -c restart "$fx/wd.log")" = 2 ]; then ok "and again after the cooldown"; else bad "cooldown did not release: $(grep -c restart "$fx/wd.log") restarts"; fi
wd_reset; : > "$fx/wrun/w1.everhealthy"; : > "$fx/wbase/w1/no-watchdog"; wd_run 12
if [ "$(grep -c restart "$fx/wd.log")" = 0 ]; then ok "no-watchdog marker makes it report-only"; else bad "watchdog ignored the no-watchdog marker"; fi

# udp: a datagram size above the outgoing interface's MTU is reported with its reason
# and never restarted; an entry end without conntrack is unknown, not dead
mkdir -p "$fx/wbase/u1" "$fx/sysnet/eth0"
printf 'role=entry\ncarrier=udp\npeer=203.0.113.9\nport=4053\n' > "$fx/wbase/u1/install.conf"
printf '#!/bin/sh\necho "203.0.113.9 via 198.51.100.1 dev eth0 src 198.51.100.7 uid 0"\n' > "$fx/wstub/ip"; chmod +x "$fx/wstub/ip"
echo 1400 > "$fx/sysnet/eth0/mtu"
ud() {   # core mtu, conntrack line or "none", runs -> leaves the health file
  local _n
  printf '{ "misc": { "workers": 2, "mtu": %s } }\n' "$1" > "$fx/wbase/u1/core.json"
  if [ "$2" = none ]; then rm -f "$fx/conntrack"; else printf '%s\n' "$2" > "$fx/conntrack"; fi
  rm -f "$fx"/wrun/u1.*; : > "$fx/wrun/u1.everhealthy"; : > "$fx/wd.log"
  for _n in $(seq 1 "$3"); do
    echo $(( $(cat "$fx/now") + 20 )) > "$fx/now"
    WDLOG="$fx/wd.log" WDNOW="$fx/now" PATH="$fx/wstub:$PATH" bash "$fx/ww-watchdog" u1 >/dev/null 2>&1 || true
  done
}
flow='ipv4     2 udp      17 29 src=203.0.113.9 dst=198.51.100.7 sport=40000 dport=4053 src=198.51.100.7 dst=203.0.113.9 sport=4053 dport=40000'
hv() { sed -n "s/^$1=//p" "$fx/wrun/u1.health"; }
ud 1500 "$flow" 12
if [ "$(hv status)" = warning ] && hv reason | grep -q 'exceed the eth0 MTU 1400' && [ "$(grep -c restart "$fx/wd.log")" = 0 ]; then
  ok "watchdog: udp datagrams above the link MTU are a warning with a reason and never restarted"
else bad "watchdog udp mtu misfit: status=$(hv status) reason=[$(hv reason)] restarts=$(grep -c restart "$fx/wd.log")"; fi
ud 1380 none 12
if [ "$(hv status)" = unknown ] && [ "$(hv links)" = '?' ] && [ "$(grep -c restart "$fx/wd.log")" = 0 ]; then
  ok "watchdog: a udp entry end without conntrack is unknown, not restarted"
else bad "watchdog udp without conntrack: status=$(hv status) links=$(hv links) restarts=$(grep -c restart "$fx/wd.log")"; fi
ud 1380 "$flow" 3
if [ "$(hv status)" = healthy ] && [ "$(hv links)" = 1 ] && [ -z "$(hv reason)" ]; then
  ok "watchdog: a fitting udp tunnel with a live flow is healthy"
else bad "watchdog udp healthy case: status=$(hv status) links=$(hv links) reason=[$(hv reason)]"; fi

printf 'mtu flag and path probe\n'
for m in 1320 1500; do
  mo=$(bash ww-install.sh entry --carrier esp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --dry-run \
        --local-ip 198.51.100.7 --spoof-src 192.0.2.25 --spoof-dst 192.0.2.50 --reality off --encrypt off --mtu $m </dev/null 2>&1)
  if [ "$(printf '%s\n' "$mo" | grep -c "\"device-mtu\": $m")" = 1 ]; then ok "--mtu $m reaches the tun device"; else bad "--mtu $m not emitted"; fi
done
md=$(bash ww-install.sh exit --carrier ping --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --dry-run --local-ip 198.51.100.7 --reality off --encrypt off </dev/null 2>&1)
if printf '%s\n' "$md" | grep -q '"device-mtu": 1380'; then ok "default device-mtu stays 1380"; else bad "default device-mtu changed"; fi
for m in 100 1501 abc; do
  if bash ww-install.sh entry --carrier esp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --dry-run --local-ip 198.51.100.7 --spoof-src 192.0.2.25 --spoof-dst 192.0.2.50 --reality off --encrypt off --mtu $m </dev/null >/dev/null 2>&1; then
    bad "--mtu $m accepted"; else ok "--mtu $m rejected"; fi
done
# the binary search, against a stubbed ping with a known path limit
mkdir -p "$fx/pstub"
cat > "$fx/pstub/ping" <<'STUB'
#!/bin/bash
# honours -s SIZE against $PATHMTU: payload + 28 must fit
while [ $# -gt 0 ]; do case "$1" in -s) s=$2; shift 2 ;; *) shift ;; esac; done
[ -n "${PATHMTU:-}" ] && [ $((s + 28)) -le "$PATHMTU" ]
STUB
chmod +x "$fx/pstub/ping"
eval "$(sed -n '/^probe_path_mtu() {/,/^}/p' ww-install.sh)"
for want in 1500 1420 1400 1346 577 576; do
  got=$(PATH="$fx/pstub:$PATH" PATHMTU=$want probe_path_mtu 203.0.113.9 || true)
  if [ "$got" = "$want" ]; then ok "probe finds a $want-byte path"; else bad "probe found '$got' on a $want-byte path"; fi
done
got=$(PATH="$fx/pstub:$PATH" PATHMTU=100 probe_path_mtu 203.0.113.9 || echo none)
if [ "$got" = none ]; then ok "probe reports nothing when even the smallest packet is lost"; else bad "probe invented '$got'"; fi

# the interactive check, with the prompt, the probe and the output stubbed
eval "$(sed -n '/^default_mtu() {/,/^}/p;/^ask_mtu_check() {/,/^}/p' ww-install.sh)"
# shellcheck disable=SC2329  # the stubs are called by the eval-ed ask_mtu_check
say() { :; }
# shellcheck disable=SC2329
die() { echo "DIE: $*" >&2; exit 9; }
PROBE=""
# shellcheck disable=SC2329
probe_path_mtu() { [ -n "$PROBE" ] && printf '%s\n' "$PROBE"; }
amc() { # kind probe answer-to-first-prompt answer-to-second -> prints resulting mtu
  # shellcheck disable=SC2034  # kind and peer are read by the eval-ed ask_mtu_check
  ( kind=$1; PROBE=$2; a1=${3:-}; a2=${4:-}; mtu=""; peer=203.0.113.9
    # shellcheck disable=SC2329
    # ask runs inside $( ), so it cannot count calls; the prompt text says which one it is
    ask() { case "$1" in *"Check the path"*) printf '%s' "${a1:-$2}" ;; *) printf '%s' "${a2:-$2}" ;; esac; }
    ask_mtu_check; printf '%s' "$mtu" )
}
if [ -z "$(amc raw 1346 n)" ]; then ok "declining the check leaves the default"; else bad "check ran after 'n'"; fi
if [ -z "$(amc raw 1500)" ]; then ok "a clean path keeps 1380"; else bad "clean path changed the mtu"; fi
if [ "$(amc raw 1346)" = 1346 ]; then ok "a narrow raw path offers its MTU"; else bad "raw path 1346 gave '$(amc raw 1346)'"; fi
if [ "$(amc ping 1346)" = 1336 ]; then ok "ping subtracts its 10-byte header"; else bad "ping path 1346 gave '$(amc ping 1346)'"; fi
if [ -z "$(amc raw '')" ]; then ok "no echo keeps the default"; else bad "unmeasurable path changed the mtu"; fi
if [ "$(amc raw 1346 y 1300)" = 1300 ]; then ok "the offered value can be overridden"; else bad "override ignored"; fi
if [ "$(amc raw 1385)" = "" ]; then ok "a path just above 1380 needs nothing"; else bad "1385 path changed the mtu"; fi
if grep -q '6|mtu)' ww-install.sh && grep -q 'Check the path MTU to a peer' ww-install.sh; then ok "menu entry 6 is wired"; else bad "menu entry 6 missing"; fi

# every menu action ends on a pause: the menu clears the screen as it redraws, so an
# action that returned, failed or died without one lost its output and its error
eval "$(sed -n '/^menu_do() {/,/^}/p' ww-install.sh)"
# shellcheck disable=SC2329  # called through menu_do "$@"
f_ok() { echo "did the thing"; }
# shellcheck disable=SC2329
f_fail() { echo "nothing to do here"; return 3; }
# shellcheck disable=SC2329
f_die() { echo "ww-install: invalid protocol: 4410"; exit 1; }
# shellcheck disable=SC2329,SC2034,SC2030
md() { ( say() { printf '%s\n' "$1"; }; take_lock() { :; }; C_YE=""; C_RST=""; menu_do "$@" </dev/null 2>&1 ); }
for f in f_ok f_fail f_die; do
  o=$(md $f); rc=$?
  if [ "$rc" = 0 ] && printf '%s\n' "$o" | grep -q 'Press Enter to continue'; then ok "menu action $f ends on a pause and the menu survives"; else bad "menu action $f: rc=$rc, no pause"; fi
done
od=$(md f_die)
if printf '%s
' "$od" | grep -q 'invalid protocol' && printf '%s
' "$od" | grep -q 'returned with exit 1'; then ok "a died action keeps its message and says it returned"; else bad "a died action lost its message"; fi
ok_out=$(md f_ok)
if printf '%s
' "$ok_out" | grep -q 'returned with exit'; then bad "a successful action claims it failed"; else ok "a successful action is not reported as failed"; fi
if grep -nE '\) \|\| true ;;' ww-install.sh | grep -qE '1\|add|2\|remove|3\|edit|4\|adopt|5\|pairing|6\|mtu'; then bad "a menu action runs without menu_do"; else ok "no tunnel-management action bypasses menu_do"; fi

# a die inside $( ) must stop a menu action too. menu_do used to run the action as
# ( ... ) || rc=$?, and bash ignores errexit for everything on the left of ||: a failed
# download inside src=$(resolve_binary) left src empty and the action carried on (a menu
# upgrade announced a new binary and restarted every tunnel). The same holds for any
# ( ... ) || true around the menu that calls menu_do, so that wrapper must stay gone.
# shellcheck disable=SC2329  # called through menu_do "$@"
f_sub() { local v; v=$(echo "ww-install: download failed" >&2; exit 1); echo "CONTINUED with [$v]"; }
osub=$(md f_sub)
if printf '%s\n' "$osub" | grep -q 'download failed' && printf '%s\n' "$osub" | grep -q 'returned with exit 1' \
   && ! printf '%s\n' "$osub" | grep -q CONTINUED; then ok "a die inside \$( ) stops a menu action"
else bad "a menu action carried on after a die inside \$( ): $(printf '%s' "$osub" | tr '\n' '|')"; fi
if grep -qE '\( *tunnel_mgmt_menu *\) *\|\|' ww-install.sh; then bad "tunnel_mgmt_menu is wrapped in ( ) ||, which switches errexit off inside menu_do"
else ok "the management menu is not run on the left of ||"; fi

# the shared binary: a swap keeps the previous one, an Add that brings a 1.5.4+ binary
# renames the other tunnels' udp nodes, and an adoption never puts the adopted unit's
# binary over one that managed tunnels already share
eval "$(sed -n '/^tunnels_list() {/,/^}/p' ww-install.sh)"
eval "$(sed -n '/^udp_rename_others() {/,/^}/p' ww-install.sh)"
eval "$(sed -n '/^replace_bin() {/,/^}/p' ww-install.sh)"
eval "$(sed -n '/^adopt_keeps_bin() {/,/^}/p' ww-install.sh)"
sb="$tmp/sharedbin"; mkdir -p "$sb/base/old-udp" "$sb/base/self" "$sb/base/plain" "$sb/empty"
for t in old-udp self plain; do printf 'slug=%s\n' "$t" > "$sb/base/$t/install.conf"; done
printf '{"nodes":[{"type":"TcpOverUdpServer"}]}\n' > "$sb/base/old-udp/nodes.json"
printf '{"nodes":[{"type":"TcpOverUdpClient"}]}\n' > "$sb/base/self/nodes.json"
printf '{"nodes":[{"type":"TcpListener"}]}\n' > "$sb/base/plain/nodes.json"
# shellcheck disable=SC2030,SC2031,SC2034,SC2329  # BASE and BIN are read by the eval-ed helpers
( BASE="$sb/base"; say() { :; }; udp_rename_others self ) 2>/dev/null
if grep -q '"KcpServer"' "$sb/base/old-udp/nodes.json" && grep -q TcpOverUdpServer "$sb/base/old-udp/nodes.json.bak-pre-kcp" \
   && grep -q TcpOverUdpClient "$sb/base/self/nodes.json" && [ ! -e "$sb/base/plain/nodes.json.bak-pre-kcp" ]; then
  ok "a binary swap renames the other tunnels' udp nodes, with a backup, and leaves the rest alone"
else bad "udp_rename_others"; fi
ia_fn=$(sed -n '/^install_all() {/,/^}/p' ww-install.sh)
# shellcheck disable=SC2016  # the literal text of the call is what is looked for
if [[ "$ia_fn" == *'udp_rename_others "$SLUG"'* ]]; then ok "install_all renames the other tunnels' udp nodes when it swaps the binary"
else bad "install_all swaps the shared binary without udp_rename_others"; fi
# a shebang, so the fixtures also count as executable where the test runs on Windows
printf '#!/bin/sh\n# old\n' > "$sb/bin"; printf '#!/bin/sh\n# new\n' > "$sb/newbin"; printf '#!/bin/sh\n# older\n' > "$sb/foreign"
# shellcheck disable=SC2030,SC2031,SC2034
( BIN="$sb/bin"; replace_bin "$sb/newbin" )
if grep -q "^# new" "$sb/bin" && grep -qs "^# old" "$sb/bin.prev"; then ok "a binary swap keeps the previous binary as .prev"
else bad "replace_bin lost the previous binary"; fi
chmod +x "$sb/bin" "$sb/foreign"
# shellcheck disable=SC2030,SC2031,SC2034
akb() { ( BASE=$1; BIN=$2; adopt_keeps_bin "$3" ); }
if akb "$sb/base" "$sb/bin" "$sb/foreign" && ! akb "$sb/empty" "$sb/bin" "$sb/foreign" && ! akb "$sb/base" "$sb/bin" "$sb/bin" \
   && ! akb "$sb/base" "$sb/bin" "" && ! akb "$sb/base" "$sb/nope" "$sb/foreign"; then
  ok "adoption keeps the shared binary when managed tunnels use it, and only then"
else bad "adopt_keeps_bin"; fi
# shellcheck disable=SC2016  # the literal text is what is looked for
if grep -q 'install -m 755 "\$v_bin" "\$BIN"' ww-install.sh; then bad "adoption still copies the adopted unit's binary over the shared one unconditionally"
else ok "adoption does not overwrite the shared binary unconditionally"; fi

# backups: every call gets its own name. One stamp per process made a second edit in
# the same menu session overwrite the backup of the first
eval "$(sed -n '/^stamp() /p;/^backup() /p' ww-install.sh)"
BACKUP=""
printf 'one\n' > "$sb/cfg"; backup "$sb/cfg"; bk1=$BACKUP
sleep 1
printf 'two\n' > "$sb/cfg"; backup "$sb/cfg"; bk2=$BACKUP
if [ -n "$bk1" ] && [ "$bk1" != "$bk2" ] && [ "$(cat "$bk1")" = one ] && [ "$(cat "$bk2")" = two ]; then ok "a second backup of a file does not overwrite the first"
else bad "backup reused a name: [$bk1] [$bk2]"; fi
backup "$sb/absent"
if [ -z "$BACKUP" ]; then ok "backup of a missing file reports no copy"; else bad "backup claimed a copy of a missing file"; fi
# shellcheck disable=SC2016  # the literal $TS is the text being looked for
if grep -q '\$TS\b' ww-install.sh; then bad "the installer still names files with the start-up stamp \$TS"; else ok "no file is named with a start-up stamp"; fi

# the recorded version is what the binary reports: --bin can install another release,
# and a chain rewritten in place (Edit -> layers) is written for the binary on the box
eval "$(sed -n '/^cfg_version() {/,/^}/p;/^bin_version() /p' ww-install.sh)"
# shellcheck disable=SC2030,SC2031,SC2034
cv() { ( WW_VERSION=v9.9.9; BIN="$fx/fake153"; bin=""; cfg_installed=$1; cfg_version ); }
if [ "$(cv 1)" = 1.5.3 ] && [ "$(cv 0)" = 9.9.9 ]; then ok "an in-place rewrite follows the installed binary, an install follows the pin"
else bad "cfg_version: in-place=$(cv 1) install=$(cv 0)"; fi
if printf '%s\n' "$u153" | grep -q 'ww_version=v1\.5\.3$' && ! printf '%s\n' "$u154" | grep -q 'ww_version=v1\.5\.3$'; then ok "install.conf records the release --bin reports"
else bad "ww_version with --bin: $(printf '%s' "$u153" | grep -o 'ww_version=.*')"; fi
# shellcheck disable=SC2016
if grep -q 'ww_version=\$WW_VERSION/' ww-install.sh; then bad "--upgrade still records the pin whatever binary runs"; else ok "--upgrade records the release the binary reports"; fi

# a re-run of a live tunnel that does not come back gets its old files again
eval "$(sed -n '/^restore_run() {/,/^}/p;/^unit_stable() {/,/^}/p' ww-install.sh)"
mkdir -p "$sb/rr/t1" "$sb/rr/units/waterwall@t1.service.d" "$sb/stub"
for n in nodes.json core.json install.conf; do printf 'old %s\n' "$n" > "$sb/rr/t1/$n.bak"; printf 'new %s\n' "$n" > "$sb/rr/t1/$n"; done
printf 'new dropin\n' > "$sb/rr/units/waterwall@t1.service.d/tun.conf"
# shellcheck disable=SC2030,SC2031,SC2034
rr() { ( DIR="$sb/rr/t1"; SLUG=t1; UNITDIR="$sb/rr/units"; restore_run "$@" ); }
rr "$sb/rr/t1/nodes.json.bak" "$sb/rr/t1/core.json.bak" "$sb/rr/t1/install.conf.bak" 1 "old dropin"
if [ "$(cat "$sb/rr/t1/nodes.json")" = "old nodes.json" ] && [ "$(cat "$sb/rr/t1/core.json")" = "old core.json" ] \
   && [ "$(cat "$sb/rr/t1/install.conf")" = "old install.conf" ] && [ "$(cat "$sb/rr/units/waterwall@t1.service.d/tun.conf")" = "old dropin" ]; then
  ok "a failed re-run puts nodes.json, core.json, install.conf and the drop-in back"
else bad "restore_run left new files in place"; fi
rr "" "" "" 0 ""
if [ ! -e "$sb/rr/units/waterwall@t1.service.d" ] && [ "$(cat "$sb/rr/t1/nodes.json")" = "old nodes.json" ]; then ok "a drop-in the tunnel did not have before is removed again"
else bad "restore_run kept a drop-in that was not there before"; fi
cat > "$sb/stub/systemctl" <<'STUB'
#!/bin/sh
# show: the next line of $PIDSEQ each call (the main PID over time); is-active: yes
case "$1" in
  show) n=$(cat "$PIDSEQ.n" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$PIDSEQ.n"; sed -n "${n}p" "$PIDSEQ" ;;
  is-active) exit 0 ;;
esac
STUB
chmod +x "$sb/stub/systemctl"
# shellcheck disable=SC2329,SC2030,SC2031
us() { printf '%s\n%s\n' "$1" "$2" > "$sb/pidseq"; rm -f "$sb/pidseq.n"
       ( sleep() { :; }; systemctl() { "$sb/stub/systemctl" "$@"; }; PIDSEQ="$sb/pidseq"; export PIDSEQ; unit_stable waterwall@t1 ); }
if us 4100 4100 && ! us 4100 4107 && ! us 0 0; then ok "a unit counts as up only when the same main PID is still there two seconds later"
else bad "unit_stable accepts a unit that is restarting"; fi
# shellcheck disable=SC2016
if [[ "$ia_fn" == *'unit_stable "$UNIT"'* ]] \
   && [[ "$ia_fn" == *'restore_run "$b_nodes" "$b_core" "$b_conf"'* ]]; then
  ok "install_all restores the previous config when a live tunnel does not come back"
else bad "install_all has no rollback for a re-run"; fi

# one liveness check everywhere a live tunnel is restarted, and --check-cover's offer to
# change a cover is for root and takes the lock (main() runs the check before both)
# shellcheck disable=SC2016
if grep -q 'sleep [0-9] && systemctl is-active' ww-install.sh; then bad "a restart is still judged by one is-active after a sleep"
else ok "every restart of a live tunnel is judged by unit_stable"; fi
# --upgrade judges a restart once: a restart command that fails must reach the capture
# revert too, not a separate "restart failed" branch that skipped it
uc_fn=$(sed -n '/^upgrade_configs() {/,/^}/p' ww-install.sh)
# shellcheck disable=SC2016
if [[ "$uc_fn" == *'if systemctl restart "waterwall@$slug" && unit_stable "waterwall@$slug"; then'* ]] \
   && [[ "$uc_fn" != *'restart failed'* ]]; then ok "--upgrade reverts refused capture settings however the restart fails"
else bad "--upgrade can skip the capture revert when the restart command fails"; fi
# the source build, as a real box needed it: g++ is checked for, only missing tools are
# installed, and the presets' ccache launcher is switched off (in the build that runs
# and in the instructions that are printed)
cb=$(sed -n '/^compile_binary() {/,/^}/p' ww-install.sh)
if printf '%s\n' "$cb" | grep -q 'for t in gcc g++ cmake ninja git; do' && ! printf '%s\n' "$cb" | grep -q 'apt-get install -y build-essential cmake ninja-build git >&2'; then
  ok "the source build checks for g++ and installs only the tools that are missing"
else bad "compile_binary does not check g++ or installs every package regardless"; fi
if printf '%s\n' "$cb" | grep -q 'waterwall_host_protoc --parallel 1 '; then ok "the source build holds the nested protoc step to one job too"
else bad "compile_binary leaves the nested protoc build at four jobs"; fi
if [ "$(printf '%s\n' "$cb" | grep -c -- '-DCMAKE_C_COMPILER_LAUNCHER= -DCMAKE_CXX_COMPILER_LAUNCHER=')" = 2 ]; then ok "the source build does not depend on ccache"
else bad "compile_binary leaves the presets' ccache launcher on"; fi
# the installer's own watchdog template is not an unmanaged unit: it was offered for
# adoption and for removal
fu_fn=$(sed -n '/^foreign_units() {/,/^}/p' ww-install.sh)
if [[ "$fu_fn" == *'waterwall@*|waterwall-watchdog@*) continue'* ]]; then ok "the watchdog template is not listed as an unmanaged unit"
else bad "foreign_units lists the installer's own watchdog template"; fi
# a restart onto a restored config first clears systemd's start-rate limit: the failed
# attempt and its retries had used it up on a real box and the good config was refused
rr_fn=$(sed -n '/^restart_restored() {/,/^}/p' ww-install.sh)
if [ "$(grep -c '^ *restart_restored "' ww-install.sh)" -ge 5 ] && [[ "$rr_fn" == *'reset-failed'* ]]; then
  ok "every rollback restart clears the start-rate limit first"
else bad "a rollback restarts without clearing the start-rate limit"; fi
cct_fn=$(sed -n '/^cover_check_tunnels() {/,/^}/p' ww-install.sh)
# shellcheck disable=SC2016
if [[ "$cct_fn" == *'take_lock; change_tunnel_cover'* ]] \
   && [[ "$cct_fn" == *'"$(id -u)" != 0'* ]]; then
  ok "--check-cover changes a tunnel only as root and under the lock"
else bad "--check-cover can change a tunnel without root or the lock"; fi
# packet-mode encryption: the entry end keeps the wire-first chain with an EncryptionServer, the
# exit end is tun-first with an EncryptionClient (the pair only works in opposite directions),
# the tun MTU drops to 1340 for the 40 bytes per packet, and tcp/udp carriers are refused
for carrier in esp ping; do
  for role in entry exit; do
    pe=$(bash ww-install.sh "$role" --carrier "$carrier" --peer 203.0.113.9 --port 4415 --pass abc123 \
           --name zz --dry-run --local-ip 198.51.100.7 --pkt-encrypt on --reality off --encrypt off </dev/null 2>&1)
    rc=$?
    nj=$(printf '%s\n' "$pe" | awk '/nodes.json ---/{f=1;next} /^----- /{f=0} f')
    [ "$role" = entry ] && etype=EncryptionServer || etype=EncryptionClient
    if [ "$rc" != 0 ]; then bad "pkt-encrypt $role/$carrier dry-run rc=$rc"; continue; fi
    if printf '%s\n' "$nj" | grep -q "\"type\": \"$etype\"" && printf '%s\n' "$nj" | grep -q '"packet-mode": true' \
       && printf '%s\n' "$nj" | grep -q '"device-mtu": 1340'; then
      ok "pkt-encrypt $role/$carrier: $etype, packet-mode, tun MTU 1340"
    else bad "pkt-encrypt $role/$carrier: wrong node, packet-mode or MTU"; fi
    if [ "$role" = exit ] && [ "$carrier" = esp ]; then
      first=$(printf '%s\n' "$nj" | grep -m1 '"name": "carrier-' | grep -o 'carrier-[a-z]*')
      if [ "$first" = carrier-tun ] && printf '%s\n' "$nj" | grep -q '"up":   { "source-ip": { "ipv4": "198.51.100.7" }'; then
        ok "pkt-encrypt exit/esp chain is tun-first with the IpOverrider roles swapped"
      else bad "pkt-encrypt exit/esp chain is not tun-first (first node: $first)"; fi
    fi
    if [ -n "$PY" ] && ! printf '%s\n' "$nj" | "$PY" -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null; then
      bad "pkt-encrypt $role/$carrier nodes.json is not valid JSON"
    fi
  done
done
for carrier in tcp udp; do
  if bash ww-install.sh entry --carrier "$carrier" --peer 203.0.113.9 --port 4415 --pass abc123 --name zz --dry-run \
       --pkt-encrypt on --reality off --encrypt off </dev/null >/dev/null 2>&1; then
    bad "--pkt-encrypt on was accepted on the $carrier carrier"
  else ok "--pkt-encrypt on is refused on the $carrier carrier"; fi
done
# an ICMP-swapped carrier port that reads as an ICMP type earns a warning, a safe one does not
w=$(bash ww-install.sh entry --carrier icmp --peer 203.0.113.9 --port 2059 --pass abc123 --name zz --dry-run \
      --local-ip 198.51.100.7 --reality off --encrypt off </dev/null 2>&1 | grep -c 'reads as ICMP type 8') || true
s=$(bash ww-install.sh entry --carrier icmp --peer 203.0.113.9 --port 4415 --pass abc123 --name zz --dry-run \
      --local-ip 198.51.100.7 --reality off --encrypt off </dev/null 2>&1 | grep -c 'reads as ICMP type') || true
if [ "$w" = 1 ] && [ "$s" = 0 ]; then ok "icmp carrier warns on port 2059 (type 8) and not on 4415"; else bad "icmp port warning: type8=$w safe=$s"; fi

# the menu takes the installer lock per action, never for the whole session (an idle
# menu used to block every other run on the box), and a command-line run still takes it
# shellcheck disable=SC2016  # the patterns match a literal $ in the installer source
if grep -q '^  ( set -e; take_lock; "\$@" )$' ww-install.sh \
   && grep -q '\[ "\$interactive" != 1 \]; then$' ww-install.sh; then
  ok "the lock is taken per menu action and per command-line run, not per menu session"
else bad "the installer lock is no longer scoped to one action"; fi

# a local binary is used only when it reports the pinned release
eval "$(sed -n '/^pinned_bin_ok() {/,/^}/p;/^bin_version() /p' ww-install.sh)"
WW_VERSION=$(sed -n 's/^WW_VERSION=\(v[0-9.]*\).*/\1/p' ww-install.sh)
printf '#!/bin/sh\necho "Waterwall %s"\n' "${WW_VERSION#v}" > "$tmp/ww-pinned"
printf '#!/bin/sh\necho "Waterwall 1.5.0"\n' > "$tmp/ww-old"
chmod +x "$tmp/ww-pinned" "$tmp/ww-old"
if pinned_bin_ok "$tmp/ww-pinned" && ! pinned_bin_ok "$tmp/ww-old" && ! pinned_bin_ok "$tmp/nope"; then
  ok "a local binary counts only when it reports $WW_VERSION"
else bad "pinned_bin_ok accepts the wrong binary"; fi
if grep -nE 'for cand in .*(/tmp/|\./)Waterwall|/tmp/ww\.zip' ww-install.sh >/dev/null; then
  bad "resolve_binary still searches /tmp or the current directory"
else ok "resolve_binary never searches /tmp or the current directory"; fi
# shellcheck disable=SC2016
if sed -n '/^resolve_binary() {/,/^}/p' ww-install.sh | grep -q 'if \[ "\$BASE" = /etc/waterwall \]; then'; then
  ok "resolve_binary skips /root fallbacks when WW_BASE overrides BASE"
else bad "resolve_binary still checks /root when WW_BASE overrides BASE"; fi

# the users listen address: default loopback, set by --users-addr, kept on a re-run
ub="$tmp/ub"; mkdir -p "$ub/entry-190"
printf 'slug=entry-190\nindex=0\nrole=entry\npeer=203.0.113.9\nport=4410\ncarrier=tcp\npass=abc123\nusers_port=443\nusers_addr=0.0.0.0\nexit_target=127.0.0.1:443\nreality=on\n' > "$ub/entry-190/install.conf"
ua() { WW_BASE="$ub" bash ww-install.sh entry --name "$1" --peer 203.0.113.9 --port "$2" --carrier tcp --pass abc123 \
         --reality off --encrypt off --dry-run "${@:3}" </dev/null 2>&1 | grep -A1 '"users_inbound"' | grep -o '"address": "[0-9.]*", "port": [0-9]*'; }
r1=$(ua entry-190 4410); r2=$(ua fresh1 4411); r3=$(ua fresh2 4412 --users-addr 0.0.0.0)
if [ "$r1" = '"address": "0.0.0.0", "port": 443' ] && [ "$r2" = '"address": "127.0.0.1", "port": 21112' ] \
   && [ "$r3" = '"address": "0.0.0.0", "port": 21112' ]; then
  ok "users listener: kept at 0.0.0.0:443 on a re-run, loopback by default, --users-addr sets it"
else bad "users listener: rerun=[$r1] default=[$r2] flag=[$r3]"; fi
if WW_BASE="$ub" bash ww-install.sh entry --name fresh3 --peer 203.0.113.9 --port 4413 --pass abc123 --dry-run \
     --users-addr nope </dev/null >/dev/null 2>&1; then bad "--users-addr accepted a non-address"
else ok "--users-addr refuses a non-address"; fi

# --proxy is gone
# (captured first: under pipefail the installer's own exit 1 would fail the pipeline)
px=$(bash ww-install.sh --proxy socks5h://127.0.0.1:1 --dry-run </dev/null 2>&1) || true
if printf '%s\n' "$px" | grep -q 'unknown argument: --proxy' && ! grep -qi 'proxy' ww-install.sh; then ok "--proxy is gone"
else bad "--proxy is still accepted or mentioned"; fi

# every release zip pick_asset can choose has a pinned SHA-256, and a download that
# does not match it is refused before anything is extracted or installed
eval "$(sed -n '/^WW_SHA_[A-Z0-9_]*=/p;/^asset_sha() {/,/^}/p' ww-install.sh)"
miss=""
while IFS= read -r a; do
  ASSET=$a; h=$(asset_sha)
  printf '%s' "$h" | grep -qE '^[0-9a-f]{64}$' || miss="$miss $a"
done < <(sed -n '/^pick_asset() {/,/^}/p' ww-install.sh | grep -oE 'Waterwall-linux-[a-z0-9-]+\.zip' | sort -u)
if [ -z "$miss" ]; then ok "every release asset has a pinned sha256"; else bad "no pinned sha256 for:$miss"; fi
fb=$(
  # shellcheck disable=SC2329,SC2034  # stubs and state read by the eval-ed fetch_binary
  {
    eval "$(sed -n '/^extract_zip() {/,/^}/p;/^fetch_binary() {/,/^}/p' ww-install.sh)"
    die() { printf 'DIE %s\n' "$*"; exit 1; }
    say() { printf '%s\n' "$*"; }
    pick_asset() { ASSET=Waterwall-linux-gcc-x64.zip; }
    curl() { local o=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && o=$2; shift; done; printf 'not the release' > "$o"; }
    BASE="$tmp/fb"; WW_MIRROR=""; WW_MIRROR_BASE=""; want_sha=""; C_YE=""; C_RST=""
    WW_VERSION=$(sed -n 's/^WW_VERSION=\(v[0-9.]*\).*/\1/p' ww-install.sh)
    fetch_binary
  } 2>&1 </dev/null
) || true
if printf '%s\n' "$fb" | grep -q 'DIE .*does not match the expected sha256' && [ ! -e "$tmp/fb/.staging" ]; then
  ok "a download that does not match the pinned sha256 is refused and discarded"
else bad "an unpinned download got through: $(printf '%s\n' "$fb" | tail -n 1)"; fi

# the udp carrier's datagram size: core misc.mtu follows the tunnel MTU for udp, 1500 otherwise
cm() { bash ww-install.sh entry --carrier "$1" --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --dry-run \
         --local-ip 198.51.100.7 --reality off --encrypt off "${@:2}" </dev/null 2>&1 \
       | awk '/core.json ---/{f=1;next} /^----- /{f=0} f' | grep -oE '"mtu": [0-9]+' | grep -oE '[0-9]+$'; }
c1=$(cm udp); c2=$(cm udp --mtu 1300); c3=$(cm tcp); c4=$(cm esp --spoof-src 192.0.2.25 --spoof-dst 192.0.2.50)
if [ "$c1" = 1380 ] && [ "$c2" = 1300 ] && [ "$c3" = 1500 ] && [ "$c4" = 1500 ]; then
  ok "core misc.mtu: udp 1380 by default and --mtu, tcp and raw keep 1500"
else bad "core misc.mtu: udp=$c1 udp--mtu1300=$c2 tcp=$c3 esp=$c4"; fi

# --upgrade gives old udp tunnels the smaller datagram size, and only replaces the old default
eval "$(sed -n '/^conf_get() /p;/^udp_mtu_upgrade() {/,/^}/p;/^has_udp_nodes() /p' ww-install.sh)"
uu="$tmp/uu"; mkdir -p "$uu"
printf '{"nodes":[{"type":"TcpOverUdpClient"}]}\n' > "$uu/udp.json"; printf '{"nodes":[{"type":"TcpConnector"}]}\n' > "$uu/tcp.json"
printf '{ "misc": { "mtu": 1500 } }\n' > "$uu/c1"; printf 'carrier=udp\n' > "$uu/conf1"
printf '{ "misc": { "mtu": 1500 } }\n' > "$uu/c2"; printf 'carrier=udp\nmtu=1300\n' > "$uu/conf2"
printf '{ "misc": { "mtu": 1400 } }\n' > "$uu/c3"
printf '{ "misc": { "mtu": 1500 } }\n' > "$uu/c4"
udp_mtu_upgrade "$uu/c1" "$uu/udp.json" "$uu/conf1"; udp_mtu_upgrade "$uu/c2" "$uu/udp.json" "$uu/conf2"
udp_mtu_upgrade "$uu/c3" "$uu/udp.json" "$uu/conf1" && bad "a hand-set udp mtu was replaced"
udp_mtu_upgrade "$uu/c4" "$uu/tcp.json" "$uu/conf1" && bad "a tcp tunnel's core mtu was replaced"
if grep -q '"mtu": 1380' "$uu/c1" && grep -q '"mtu": 1300' "$uu/c2" && grep -q '"mtu": 1400' "$uu/c3" && grep -q '"mtu": 1500' "$uu/c4"; then
  ok "upgrade: udp 1500 becomes 1380 or the saved mtu; hand-set values and tcp stay"
else bad "udp_mtu_upgrade patched the wrong files"; fi

# the bench reports what arrived at the exit, probes before it measures, and turns a
# refused or reset connection into a line instead of a traceback
if [ -n "$PY" ]; then
  sed -n '/^write_bench_py() {/,/^}/p' ww-install.sh | sed -n "/<<'PY'/,/^PY\$/p" | sed '1d;$d' > "$tmp/bench.py"
  bp=$((20000 + RANDOM % 9000))
  "$PY" "$tmp/bench.py" sink "$bp" > "$tmp/sink.out" 2>&1 &
  spid=$!; sleep 1
  pr=$("$PY" "$tmp/bench.py" probe "$bp" 2>&1); sd=$("$PY" "$tmp/bench.py" send "$bp" 3 2>&1)
  kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
  nb=$("$PY" "$tmp/bench.py" send "$((bp + 1))" 1 2>&1) && nrc=0 || nrc=$?
  # through a relay that drops the return path the moment the sender half-closes (what
  # WaterWall did: the sink saw every byte and its count never came back), the bench
  # must still report the delivery, since it announces its length instead of closing
  cat > "$tmp/relay.py" <<'RELAY'
import socket, sys, threading
lp, up = int(sys.argv[1]), int(sys.argv[2])
def pump(c):
    u = socket.create_connection(("127.0.0.1", up))
    def back():
        try:
            while True:
                d = u.recv(65536)
                if not d: break
                c.sendall(d)
        except OSError: pass
    threading.Thread(target=back, daemon=True).start()
    try:
        while True:
            d = c.recv(65536)
            if not d: break          # half-close from the sender: tear everything down
            u.sendall(d)
    except OSError: pass
    for x in (u, c):
        try: x.close()
        except OSError: pass
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.bind(("127.0.0.1", lp)); l.listen(16)
while True:
    c, _ = l.accept()
    threading.Thread(target=pump, args=(c,), daemon=True).start()
RELAY
  "$PY" "$tmp/bench.py" sink "$((bp + 2))" > "$tmp/sink2.out" 2>&1 &
  spid=$!
  "$PY" "$tmp/relay.py" "$((bp + 3))" "$((bp + 2))" > /dev/null 2>&1 &
  rpid=$!; sleep 1
  rs=$("$PY" "$tmp/bench.py" send "$((bp + 3))" 2 2>&1) || true
  kill "$spid" "$rpid" 2>/dev/null; wait "$spid" "$rpid" 2>/dev/null
  if printf '%s' "$rs" | grep -q '^2.0 MB delivered in'; then ok "bench: delivery is confirmed through a relay that drops the return path on half-close"
  else bad "bench through a half-close-dropping relay: [$rs]"; fi
  if [ "$pr" = ok ] && printf '%s' "$sd" | grep -q '^3.0 MB delivered in' && grep -q 'sink received 3145728 bytes' "$tmp/sink.out" \
     && [ "$nrc" = 1 ] && printf '%s' "$nb" | grep -q '^failed: ' && ! printf '%s' "$nb" | grep -q Traceback; then
    ok "bench: probe, delivered-byte count from the sink, and a plain failure line"
  else bad "bench: probe=[$pr] send=[$sd] none=[$nb rc=$nrc]"; fi
else skip "bench script (no python)"; fi

# the no-echo diagnosis names a ping carrier or an old-deny-list raw tunnel, else blames the path
eval "$(sed -n '/^no_echo_diagnosis() {/,/^}/p' ww-install.sh)"
ne="$fx/ne"; mkdir -p "$ne/pingt" "$ne/oldt" "$ne/newt"
echo '{"nodes":[{"name":"p","type": "PingClient"}]}' > "$ne/pingt/nodes.json"
echo '{"nodes":[{"name":"r","type":"RawSocket","settings":{"dont-capture-protocols": [6, 17]}}]}' > "$ne/oldt/nodes.json"
echo '{"nodes":[{"name":"r","type":"RawSocket","settings":{"capture-protocols": [50]}}]}' > "$ne/newt/nodes.json"
# shellcheck disable=SC2329,SC2034,SC2030,SC2031
ne_run() { ( BASE=$1; C_YE=""; C_RST=""; say() { printf '%s\n' "$1"; }; systemctl() { return 0; }; no_echo_diagnosis 192.0.2.1 ) 2>&1; }
mkdir -p "$ne/only-new"; cp -r "$ne/newt" "$ne/only-new/"
o=$(ne_run "$ne")
if printf '%s\n' "$o" | grep -q 'ping carrier.*pingt' && printf '%s\n' "$o" | grep -q 'old capture filter.*oldt'; then ok "no-echo diagnosis names the ping carrier and the old-filter tunnel"; else bad "no-echo diagnosis missed a culprit: $o"; fi
o=$(ne_run "$ne/only-new")
if printf '%s\n' "$o" | grep -q 'peer or the path drops ping'; then ok "no-echo diagnosis blames the path when no tunnel captures ICMP"; else bad "no-echo diagnosis on a clean box: $o"; fi

# applying a number to an existing tunnel, with systemctl stubbed
eval "$(sed -n '/^conf_get() /p;/^default_mtu() {/,/^}/p;/^restart_restored() {/,/^}/p;/^apply_mtu() {/,/^}/p;/^has_udp_nodes() /p;/^json_ok() {/,/^}/p;/^tunnels_list() {/,/^}/p' ww-install.sh)"
mkdir -p "$fx/mstub" "$fx/mbase/rawt" "$fx/mbase/tcpt"
printf 'role=entry\ncarrier=raw\ntun=wwesp0\nnet=172.31.90\n' > "$fx/mbase/rawt/install.conf"
printf '{"name":"t","nodes":[{"name":"carrier-tun","type":"TunDevice","settings":{"device-name":"wwesp0","device-ip":"172.31.90.1/24","device-mtu": 1380}}]}\n' > "$fx/mbase/rawt/nodes.json"
printf 'role=entry\ncarrier=tcp\n' > "$fx/mbase/tcpt/install.conf"
printf '{"name":"t","nodes":[{"name":"x","type":"TcpListener","settings":{}}]}\n' > "$fx/mbase/tcpt/nodes.json"
cat > "$fx/mstub/systemctl" <<'STUB'
#!/bin/sh
# state in $SYSSTATE; a restart fails (stays inactive) while the tunnel's nodes.json asks for device-mtu 700
case "$1" in
  is-active) s=$(cat "$SYSSTATE"); [ "$2" = "--quiet" ] || echo "$s"; [ "$s" = active ] ;;
  show) if [ "$(cat "$SYSSTATE")" = active ]; then echo 4242; else echo 0; fi ;;   # MainPID, for unit_stable
  restart) echo restart >> "$SYSLOG"
           if grep -q '"device-mtu": 700' "$MB/${2#waterwall@}/nodes.json" 2>/dev/null; then echo inactive > "$SYSSTATE"; exit 1; fi
           echo active > "$SYSSTATE" ;;
esac
STUB
chmod +x "$fx/mstub/systemctl"
# shellcheck disable=SC2031
export C_GR="" C_RST=""
am() { # slug mtu -> exit status; BASE and the stub state come from the caller
  # shellcheck disable=SC2034,SC2030
  ( BASE="$fx/mbase"; MB="$fx/mbase"; dry=${DRY:-0}; SYSLOG="$fx/sys.log"; SYSSTATE="$fx/sys.state"
    export MB SYSLOG SYSSTATE
    PATH="$fx/mstub:$PATH"; apply_mtu "$1" "$2" ) >/dev/null 2>&1
}
nm() { grep -oE '"device-mtu": *[0-9]+' "$fx/mbase/rawt/nodes.json" | grep -oE '[0-9]+$'; }
: > "$fx/sys.log"; echo active > "$fx/sys.state"
if am rawt 1320 && [ "$(nm)" = 1320 ] && grep -q '^mtu=1320$' "$fx/mbase/rawt/install.conf" \
   && grep -q '"device-mtu": 1380' "$fx/mbase/rawt/nodes.json.bak-pre-mtu" && [ "$(grep -c restart "$fx/sys.log")" = 1 ]; then
  ok "set-mtu patches the config, records it, keeps a backup and restarts once"
else bad "set-mtu did not apply 1320 cleanly"; fi
if am rawt 1320 && [ "$(grep -c restart "$fx/sys.log")" = 1 ]; then ok "the same number again changes and restarts nothing"; else bad "repeat apply restarted or failed"; fi
if am rawt 1380 && [ "$(nm)" = 1380 ] && ! grep -q '^mtu=' "$fx/mbase/rawt/install.conf"; then ok "back to the default drops the saved value"; else bad "returning to 1380 left mtu= behind"; fi
if am tcpt 1320; then bad "set-mtu accepted a tcp tunnel"; else ok "a tunnel with no tun device is refused"; fi
if am rawt 100 || am rawt abc; then bad "set-mtu accepted a bad number"; else ok "out-of-range and non-numeric values are refused"; fi
if am nosuch 1320; then bad "set-mtu accepted an unknown tunnel"; else ok "an unknown tunnel is refused"; fi
n_before=$(grep -c restart "$fx/sys.log")
if am rawt 700; then bad "a failed restart was reported as success"; else
  if [ "$(nm)" = 1380 ] && ! grep -q '^mtu=' "$fx/mbase/rawt/install.conf" && [ "$(grep -c restart "$fx/sys.log")" = $((n_before + 2)) ] \
     && [ "$(cat "$fx/sys.state")" = active ]; then ok "a tunnel that does not come back gets its old config and a restart"; else bad "revert after a failed restart is incomplete (mtu $(nm), state $(cat "$fx/sys.state"))"; fi
fi
# a udp tunnel's MTU lives in core.json (the datagram size), not in a tun device
mkdir -p "$fx/mbase/udpt"
printf 'role=entry\ncarrier=udp\n' > "$fx/mbase/udpt/install.conf"
printf '{"name":"t","nodes":[{"name":"udp_server","type":"TcpOverUdpServer","settings":{}}]}\n' > "$fx/mbase/udpt/nodes.json"
printf '{ "misc": { "workers": 2, "mtu": 1500, "libs-path": "libs/" }, "configs": ["nodes.json"] }\n' > "$fx/mbase/udpt/core.json"
echo active > "$fx/sys.state"
if am udpt 1300 && grep -q '"mtu": 1300' "$fx/mbase/udpt/core.json" && grep -q '^mtu=1300$' "$fx/mbase/udpt/install.conf" \
   && grep -q '"mtu": 1500' "$fx/mbase/udpt/core.json.bak-pre-mtu"; then
  ok "set-mtu on a udp tunnel sets its datagram size in core.json"
else bad "set-mtu did not patch the udp tunnel's core.json"; fi

echo inactive > "$fx/sys.state"; n_before=$(grep -c restart "$fx/sys.log")
if am rawt 1300 && [ "$(nm)" = 1300 ] && [ "$(grep -c restart "$fx/sys.log")" = "$n_before" ]; then ok "a stopped tunnel is saved without being started"; else bad "stopped tunnel was started or not saved"; fi
echo active > "$fx/sys.state"; n_before=$(grep -c restart "$fx/sys.log")
if DRY=1 am rawt 1200 && [ "$(nm)" = 1300 ] && [ "$(grep -c restart "$fx/sys.log")" = "$n_before" ]; then ok "--dry-run changes nothing"; else bad "--dry-run modified the tunnel"; fi

printf 'opaque-flow-mode flag\n'
printf '#!/bin/sh\necho "Waterwall version 1.5.42"\n' > "$tmp/fake154"; chmod +x "$tmp/fake154"
for role in entry exit; do
  o=$(bash ww-install.sh "$role" --carrier ping --peer 203.0.113.9 --port 4053 --pass abc123 --name zz \
        --dry-run --local-ip 198.51.100.7 --reality off --encrypt off --opaque auto </dev/null 2>&1)
  if [ "$(printf '%s\n' "$o" | grep -c '"opaque-flow-mode": "auto"')" = 1 ]; then ok "$role ping emits auto"; else bad "$role ping --opaque auto not emitted exactly once"; fi
  d=$(bash ww-install.sh "$role" --carrier ping --peer 203.0.113.9 --port 4053 --pass abc123 --name zz \
        --dry-run --local-ip 198.51.100.7 --reality off --encrypt off </dev/null 2>&1)
  if [ "$(printf '%s\n' "$d" | grep -c '"opaque-flow-mode": "peer"')" = 1 ] && printf '%s\n' "$d" | grep -q '"IpOverrider"'; then ok "$role ping v1.6 defaults to peer"; else bad "$role ping v1.6 does not default to peer with IpOverrider"; fi
  d_old=$(bash ww-install.sh "$role" --carrier ping --peer 203.0.113.9 --port 4053 --pass abc123 --name zz \
        --bin "$tmp/fake154" --dry-run --local-ip 198.51.100.7 --reality off --encrypt off </dev/null 2>&1)
  if [ "$(printf '%s\n' "$d_old" | grep -c '"opaque-flow-mode": "auto"')" = 1 ]; then ok "$role ping pre-1.6 defaults to auto"; else bad "$role ping pre-1.6 does not default to auto exactly once"; fi
  e=$(bash ww-install.sh "$role" --carrier esp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz \
        --dry-run --local-ip 198.51.100.7 --spoof-src 192.0.2.25 --spoof-dst 192.0.2.50 --reality off --encrypt off </dev/null 2>&1)
  if printf '%s\n' "$e" | grep -q opaque-flow-mode; then bad "$role esp got an opaque-flow-mode"; else ok "$role esp keeps the binary default"; fi
done
if bash ww-install.sh entry --carrier ping --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --dry-run \
     --local-ip 198.51.100.7 --reality off --encrypt off --opaque nonsense </dev/null >/dev/null 2>&1; then
  bad "--opaque accepted an invalid value"; else ok "--opaque rejects invalid values"; fi

printf 'capture filter upgrade\n'
# run the real helpers: pull their definitions out of the installer and source them
eval "$(sed -n '/^ver_ge() /p;/^cap_upgrade() {/,/^}/p;/^opq_upgrade() {/,/^}/p' ww-install.sh)"
if ver_ge v1.5.3 1.5.3 && ver_ge 1.5.10 1.5.3 && ! ver_ge 1.5.2 1.5.3; then ok "ver_ge"; else bad "ver_ge compares versions wrongly"; fi
old='{ "type": "RawSocket", "settings": { "capture-ip": "x", "dont-capture-protocols": [6, 17], "multi-queue": true }, "next": "s" },
{ "type": "IpManipulator", "settings": { "protoswap-tcp": 50 } }'
printf '%s\n' "$old" > "$tmp/up.json"
if cap_upgrade "$tmp/up.json" && grep -q '"capture-protocols": \[50\]' "$tmp/up.json" && ! grep -q dont-capture "$tmp/up.json"; then
  ok "deny list becomes the carrier allowlist"
else bad "cap_upgrade did not convert a raw tunnel"; fi
if cap_upgrade "$tmp/up.json"; then bad "cap_upgrade is not idempotent"; else ok "second run is a no-op"; fi
printf '%s\n%s\n' "$old" '{ "type": "IpManipulator", "settings": { "protoswap-tcp": 99 } }' > "$tmp/multi.json"
if cap_upgrade "$tmp/multi.json"; then bad "cap_upgrade guessed between two carrier protocols"; else ok "two carrier protocols left alone"; fi
printf '%s\n' '{ "type": "RawSocket", "settings": { "dont-capture-protocols": [6, 17] } }, { "type": "PingServer" }' > "$tmp/ping.json"
if cap_upgrade "$tmp/ping.json" && grep -q '"capture-protocols": \[1\]' "$tmp/ping.json"; then ok "ping carrier gets protocol 1"; else bad "ping upgrade"; fi

p='{ "type": "RawSocket", "settings": { "capture-ip": "x", "multi-queue": true } }, { "type": "PingServer" }'
printf '%s
' "$p" > "$tmp/pg.json"
if opq_upgrade "$tmp/pg.json" && grep -q '"multi-queue": true, "opaque-flow-mode": "auto" }' "$tmp/pg.json"; then ok "ping tunnel gains auto on upgrade"; else bad "opq_upgrade did not patch a ping tunnel"; fi
if opq_upgrade "$tmp/pg.json"; then bad "opq_upgrade is not idempotent"; else ok "opq_upgrade second run is a no-op"; fi
if opq_upgrade "$tmp/up.json" 2>/dev/null; then bad "opq_upgrade touched a raw tunnel"; else ok "raw tunnel left alone"; fi

if [ -z "$PY" ]; then
  skip "analyzer fixtures and static scan (no working python)"
  printf '\n%s\n' "$([ "$fail" = 0 ] && echo "selftest passed" || echo "selftest FAILED")"
  exit "$fail"
fi

printf 'adoption analyzer\n'
"$PY" - "$tmp" <<'EXTRACT'
import re, sys
src = open("ww-install.sh", encoding="utf-8").read()
m = re.search(r"python3 - \"\$1\" \"\$2\" <<'PY'\n(.*?)\nPY\n", src, re.S)
open(sys.argv[1] + "/an.py", "w", encoding="utf-8").write(m.group(1))
EXTRACT
cat > "$tmp/entry2.json" <<'JSON'
{"name":"t","config-version":1,"core-minimum-version":0,"nodes":[
 {"name":"carrier-in","type":"RawSocket","settings":{"capture-filter-mode":"source-ip","capture-ip":"192.0.2.50"},"next":"carrier-swap"},
 {"name":"carrier-swap","type":"IpManipulator","settings":{"protoswap-tcp":50},"next":"carrier-addr"},
 {"name":"carrier-addr","type":"IpOverrider","settings":{"up":{"source-ip":{"ipv4":"172.31.90.2"},"dest-ip":{"ipv4":"172.31.90.1"}},"down":{"source-ip":{"ipv4":"192.0.2.25"},"dest-ip":{"ipv4":"203.0.113.9"}}},"next":"carrier-tun"},
 {"name":"carrier-tun","type":"TunDevice","settings":{"device-name":"wwesp0","device-ip":"172.31.90.1/24"}},
 {"name":"peers_a","type":"TcpListener","settings":{"address":"0.0.0.0","port":2053,"whitelist":["172.31.90.2/32"]},"next":"reverse_a"},
 {"name":"reverse_a","type":"ReverseServer","settings":{},"next":"bridge_a2"},
 {"name":"bridge_a2","type":"Bridge","settings":{"pair":"bridge_a1"}},
 {"name":"bridge_a1","type":"Bridge","settings":{"pair":"bridge_a2"}},
 {"name":"users_a","type":"TcpListener","settings":{"address":"127.0.0.1","port":2097},"next":"bridge_a1"},
 {"name":"peers_b","type":"TcpListener","settings":{"address":"0.0.0.0","port":2055,"whitelist":["198.51.100.9/32"]},"next":"reverse_b"},
 {"name":"reverse_b","type":"ReverseServer","settings":{},"next":"bridge_b2"},
 {"name":"bridge_b2","type":"Bridge","settings":{"pair":"bridge_b1"}},
 {"name":"bridge_b1","type":"Bridge","settings":{"pair":"bridge_b2"}},
 {"name":"users_b","type":"TcpListener","settings":{"address":"127.0.0.1","port":2098},"next":"bridge_b1"},
 {"name":"stray","type":"TunDevice","settings":{"device-name":"wwesp9","device-ip":"172.31.99.1/24"}}]}
JSON
cat > "$tmp/khnoexit.json" <<'JSON'
{"name":"t","config-version":1,"core-minimum-version":0,"nodes":[
 {"name":"br_l","type":"Bridge","settings":{"pair":"br_r"},"next":"rc"},
 {"name":"br_r","type":"Bridge","settings":{"pair":"br_l"},"next":"rc"},
 {"name":"rc","type":"ReverseClient","settings":{"minimum-unused":8},"next":"tcp"},
 {"name":"tcp","type":"TcpConnector","settings":{"address":"203.0.113.50","port":2053}}]}
JSON
if "$PY" -I "$tmp/an.py" "$tmp/entry2.json" "$tmp/a1" 2>"$tmp/e1"; then
  if grep -qx 'CHAIN_COUNT=2' "$tmp/a1/summary.env" && grep -qx 'ORPHAN_COUNT=1' "$tmp/a1/summary.env"; then
    ok "two chains, one orphan"
  else
    bad "chain/orphan counts"
  fi
  if grep -qx "v_kind=raw" "$tmp/a1/chain-1.env" && grep -qx "v_port=2053" "$tmp/a1/chain-1.env"; then
    ok "chain 1 fields"
  else
    bad "chain 1 fields"
  fi
  if grep -qx "v_port=2055" "$tmp/a1/chain-2.env"; then ok "chain 2 fields"; else bad "chain 2 fields"; fi
else
  bad "analyzer crashed on the two-chain fixture: $(tail -n 1 "$tmp/e1")"
fi
if "$PY" -I "$tmp/an.py" "$tmp/khnoexit.json" "$tmp/a2" 2>/dev/null; then
  if grep -qx "v_exit=''" "$tmp/a2/chain-1.env"; then
    ok "missing exit stays empty"
  else
    bad "missing exit was invented"
  fi
else
  bad "analyzer crashed on the exit-less fixture"
fi

# read_conf never executes shell metacharacters, --net parses 3- or 4-octet inputs, and tcp/udp do not consume tun indices
rc_base="$tmp/rcb"; mkdir -p "$rc_base/t1" "$rc_base/t2"
# shellcheck disable=SC2016
printf 'slug=t1\nindex=0\ncarrier=tcp\nrole=entry\npeer=203.0.113.9\nport=4410\npass=$(touch "%s/pwned")\n' "$tmp" > "$rc_base/t1/install.conf"
printf 'slug=t2\nindex=3\ncarrier=raw\nproto=50\ntun=wwesp3\nnet=10.20.30\nrole=entry\npeer=203.0.113.9\nport=4411\npass=abc123\n' > "$rc_base/t2/install.conf"
(
  # shellcheck disable=SC2034
  eval "$(sed -n '/^is_ping_kind() /p;/^is_tun_kind() /p;/^default_mtu() {/,/^}/p;/^read_conf() {/,/^}/p;/^load_tunnel() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2034
  BASE="$rc_base"; load_tunnel t1
) >/dev/null 2>&1 || true
if [ ! -e "$tmp/pwned" ]; then ok "read_conf does not execute command substitutions in install.conf"; else bad "install.conf executed shell code"; fi
t2_out=$(WW_BASE="$rc_base" bash ww-install.sh entry --name t2 --peer 203.0.113.9 --port 4411 --carrier esp --pass abc123 --local-ip 198.51.100.7 --spoof-src 192.0.2.25 --spoof-dst 192.0.2.50 --reality off --encrypt off --dry-run </dev/null 2>&1)
if printf '%s\n' "$t2_out" | grep -q 'tun=wwesp3 net=10.20.30 '; then ok "updating an existing raw tunnel preserves its tun and net"; else bad "existing raw tunnel lost tun/net"; fi
n3_out=$(WW_BASE="$rc_base" bash ww-install.sh entry --name t3 --peer 203.0.113.9 --port 4412 --carrier esp --pass abc123 --local-ip 198.51.100.7 --spoof-src 192.0.2.25 --spoof-dst 192.0.2.50 --net 10.10.20.0/24 --reality off --encrypt off --dry-run </dev/null 2>&1)
if printf '%s\n' "$n3_out" | grep -q 'tun=wwesp0 net=10.10.20 '; then ok "tcp tunnel does not consume wwesp0 and --net accepts 10.10.20.0/24"; else bad "next_index or --net 4-octet failed"; fi
if WW_BASE="$rc_base" bash ww-install.sh entry --name t4 --peer 203.0.113.9 --port 4413 --carrier esp --pass abc123 --local-ip 198.51.100.7 --net not-an-ip --reality off --encrypt off --dry-run </dev/null >/dev/null 2>&1; then
  bad "--net accepted an invalid subnet"; else ok "--net rejects an invalid subnet"; fi
bp_out=$(
  eval "$(sed -n '/^is_ipv6() {/,/^}/p;/^expand_ipv6() {/,/^}/p;/^is_private6() {/,/^}/p;/^detect_local_ip6() {/,/^}/p;/^detect_peer_local_ip() {/,/^}/p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^default_mtu() {/,/^}/p;/^is_raw() /p;/^carrier_arg() {/,/^}/p;/^pairing_cmd() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2034
  SLUG=btest local_ip=198.51.100.7 port=4414 kind=tcp proto="" sdst="" ssrc="" reality=off encrypt=off pkt_encrypt=off pass=abc123 workers="" opaque="" MTU=1380 bench=1 BENCH_MB=20 NET="" users_port=21112 exit_target=127.0.0.1:9200 sni=""
  pairing_cmd
)
if printf '%s\n' "$bp_out" | grep -q -- '--bench' && ! printf '%s\n' "$bp_out" | grep -qE -- '--users-port|--exit'; then
  ok "bench pairing command omits --users-port and --exit"
else bad "bench pairing command leaked --users-port/--exit: $bp_out"; fi

# sync_edited_cover resolves a hostname in dest-visitor to IPv4 and syncs install.conf
sec_dir="$tmp/sec"; mkdir -p "$sec_dir"
printf 'role=entry\nreality=on\nsni=old.test\ncover=192.0.2.85:443\n' > "$sec_dir/install.conf"
cat > "$sec_dir/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "dest-visitor", "type": "TcpConnector",
      "settings": { "address": "newsite.test", "port": 443, "nodelay": true } }
] }
JSON
(
  eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^jp() /p;/^jnum() /p;/^sync_edited_cover() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329,SC2034
  lookup_ipv4() { [ "$1" = "newsite.test" ] && printf '198.51.100.42'; }
  # shellcheck disable=SC2329,SC2034
  cover_check() { return 0; }
  # shellcheck disable=SC2329,SC2034
  say() { :; }
  # shellcheck disable=SC2034
  DIR="$sec_dir" sni="old.test" cover="192.0.2.85:443" C_YE="" C_RST=""
  sync_edited_cover "$sec_dir/nodes.json"
)
if grep -q '"address": "198.51.100.42"' "$sec_dir/nodes.json" \
   && grep -qx 'sni=newsite.test' "$sec_dir/install.conf" \
   && grep -qx 'cover=198.51.100.42:443' "$sec_dir/install.conf"; then
  ok "sync_edited_cover resolves dest-visitor hostname to IPv4 and syncs install.conf"
else
  bad "sync_edited_cover failed to resolve or sync"
fi

# menu_cover_check offers to change the cover when found unsuitable and updates nodes.json + install.conf
mcc_base="$tmp/mcc"; mkdir -p "$mcc_base/t1"
printf 'slug=t1\nrole=entry\nreality=on\nsni=bad.test\ncover=192.0.2.85:443\n' > "$mcc_base/t1/install.conf"
cat > "$mcc_base/t1/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "dest-visitor", "type": "TcpConnector",
      "settings": { "address": "192.0.2.85", "port": 443, "nodelay": true } }
] }
JSON
(
  eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_port() {/,/^}/p;/^is_raw() /p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^default_mtu() {/,/^}/p;/^valid_hostport() {/,/^}/p;/^check_hostport() {/,/^}/p;/^reset_state() {/,/^}/p;/^conf_get() /p;/^tunnels_list() {/,/^}/p;/^read_conf() {/,/^}/p;/^load_tunnel() {/,/^}/p;/^pick_tunnel() {/,/^}/p;/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^apply_cover() {/,/^}/p;/^prompt_new_cover() {/,/^}/p;/^change_tunnel_cover() {/,/^}/p;/^menu_cover_check() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329,SC2034
  lookup_ipv4() { [ "$1" = "good.test" ] && printf '198.51.100.99'; }
  # shellcheck disable=SC2329,SC2034
  cover_check() { COVER_WARN=0; [ "$2" = "good.test" ]; }
  # shellcheck disable=SC2329,SC2034
  systemctl() { return 1; }
  # shellcheck disable=SC2329,SC2034
  say() { :; }
  # shellcheck disable=SC2329,SC2034
  ask() {
    case "$1" in
      *"Change the cover"*) printf 'y' ;;
      *"New SNI domain"*)   printf 'good.test' ;;
      *"Cover HOST:PORT"*)  printf '%s' "$2" ;;
      *)                    printf '%s' "$2" ;;
    esac
  }
  # shellcheck disable=SC2034
  BASE="$mcc_base" C_YE="" C_GR="" C_RST=""
  menu_cover_check
)
if grep -q '"address": "198.51.100.99"' "$mcc_base/t1/nodes.json" \
   && grep -qx 'sni=good.test' "$mcc_base/t1/install.conf" \
   && grep -qx 'cover=198.51.100.99:443' "$mcc_base/t1/install.conf"; then
  ok "menu_cover_check offers to replace an unsuitable cover and updates nodes.json + install.conf"
else
  bad "menu_cover_check did not replace unsuitable cover"
fi

# switching a managed tunnel between reverse-reality and reverse-non-reality via CLI and menu
sw_base="$tmp/swb"; mkdir -p "$sw_base/t1"
printf 'slug=t1\nindex=0\ntun=wwesp0\nnet=10.10.10\nrole=entry\npeer=203.0.113.9\nport=4410\ncarrier=raw\nproto=50\npass=abc123\nlocal_ip=198.51.100.7\nusers_port=21112\nexit_target=127.0.0.1:21112\ncover=192.0.2.85:443\nsni=cover.example.com\nreality=on\nencrypt=off\n' > "$sw_base/t1/install.conf"
sw_off=$(WW_BASE="$sw_base" bash ww-install.sh --name t1 --reality off --encrypt on --dry-run </dev/null 2>&1)
if printf '%s\n' "$sw_off" | grep -q '"EncryptionServer"' \
   && ! printf '%s\n' "$sw_off" | grep -q '"RealityServer"' \
   && ! printf '%s\n' "$sw_off" | grep -q '"dest-visitor"' \
   && printf '%s\n' "$sw_off" | grep -q 'reality=off encrypt=on'; then
  ok "CLI --name <existing> --reality off switches tunnel to reverse-non-reality without retyping pair"
else
  bad "CLI --name <existing> --reality off failed"
fi
printf '{"nodes":[]}\n' > "$sw_base/t1/nodes.json"
printf '{}\n' > "$sw_base/t1/core.json"
(
  eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_ipv6() {/,/^}/p;/^expand_ipv6() {/,/^}/p;/^is_private6() {/,/^}/p;/^detect_local_ip6() {/,/^}/p;/^detect_peer_local_ip() {/,/^}/p;/^ip_cidr() /p;/^listen_bind() /p;/^url_host() /p;/^is_port() {/,/^}/p;/^is_raw() /p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^is_udp_kind() /p;/^default_mtu() {/,/^}/p;/^core_mtu() /p;/^core_json() {/,/^unit_file() {/p;/^valid_hostport() {/,/^}/p;/^check_hostport() {/,/^}/p;/^reset_state() {/,/^}/p;/^read_conf() {/,/^}/p;/^load_tunnel() {/,/^}/p;/^write_state() {/,/^}/p;/^proto_label() {/,/^}/p;/^carrier_arg() {/,/^}/p;/^pairing_cmd() {/,/^}/p;/^pairing() {/,/^}/p;/^peer_update_hint() {/,/^}/p;/^layer_pairing() {/,/^}/p;/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^read_nodes_ports() {/,/^}/p;/^preserve_nodes_ports() {/,/^}/p;/^prompt_new_cover() {/,/^}/p;/^has_custom_nodes() {/,/^}/p;/^change_tunnel_layers() {/,/^}/p' ww-install.sh | grep -v '^unit_file() {')"
  # shellcheck disable=SC2034  # read by the eval-ed cfg_version; no binary here, so it falls back to the pin
  BIN="$tmp/no-such-binary"
  # shellcheck disable=SC2329,SC2034
  lookup_ipv4() { [ "$1" = "fresh.test" ] && printf '198.51.100.77'; }
  # shellcheck disable=SC2329,SC2034
  resolve_domain_ip() { printf '198.51.100.77'; }
  # shellcheck disable=SC2329,SC2034
  cover_check() { COVER_WARN=0; return 0; }
  # shellcheck disable=SC2329,SC2034
  systemctl() { return 1; }
  # shellcheck disable=SC2329,SC2034
  say() { :; }
  # shellcheck disable=SC2034
  BASE="$sw_base" WW_VERSION="v1.5.42" C_CY="" C_YE="" C_GR="" C_RST=""
  # 1) Switch from reality=on to reality=off with AEAD encryption
  # shellcheck disable=SC2329
  ask() {
    case "$1" in
      *"Switch to reverse-non-reality"*) printf '2' ;;
      *"Add an encryption layer"*)       printf 'y' ;;
      *)                                 printf '%s' "$2" ;;
    esac
  }
  change_tunnel_layers t1
)
if grep -q '"EncryptionServer"' "$sw_base/t1/nodes.json" \
   && ! grep -q '"RealityServer"' "$sw_base/t1/nodes.json" \
   && grep -qx 'reality=off' "$sw_base/t1/install.conf" \
   && grep -qx 'encrypt=on' "$sw_base/t1/install.conf"; then
  ok "change_tunnel_layers switches reality=on -> reality=off (AEAD) and rebuilds nodes.json"
else
  bad "change_tunnel_layers failed reality=on -> reality=off"
fi
(
  eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_ipv6() {/,/^}/p;/^expand_ipv6() {/,/^}/p;/^is_private6() {/,/^}/p;/^detect_local_ip6() {/,/^}/p;/^detect_peer_local_ip() {/,/^}/p;/^ip_cidr() /p;/^listen_bind() /p;/^url_host() /p;/^is_port() {/,/^}/p;/^is_raw() /p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^is_udp_kind() /p;/^default_mtu() {/,/^}/p;/^core_mtu() /p;/^core_json() {/,/^unit_file() {/p;/^valid_hostport() {/,/^}/p;/^check_hostport() {/,/^}/p;/^reset_state() {/,/^}/p;/^read_conf() {/,/^}/p;/^load_tunnel() {/,/^}/p;/^write_state() {/,/^}/p;/^proto_label() {/,/^}/p;/^carrier_arg() {/,/^}/p;/^pairing_cmd() {/,/^}/p;/^pairing() {/,/^}/p;/^peer_update_hint() {/,/^}/p;/^layer_pairing() {/,/^}/p;/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^read_nodes_ports() {/,/^}/p;/^preserve_nodes_ports() {/,/^}/p;/^prompt_new_cover() {/,/^}/p;/^has_custom_nodes() {/,/^}/p;/^change_tunnel_layers() {/,/^}/p' ww-install.sh | grep -v '^unit_file() {')"
  # shellcheck disable=SC2034  # read by the eval-ed cfg_version; no binary here, so it falls back to the pin
  BIN="$tmp/no-such-binary"
  # shellcheck disable=SC2329,SC2034
  lookup_ipv4() { [ "$1" = "fresh.test" ] && printf '198.51.100.77'; }
  # shellcheck disable=SC2329,SC2034
  resolve_domain_ip() { printf '198.51.100.77'; }
  # shellcheck disable=SC2329,SC2034
  cover_check() { COVER_WARN=0; return 0; }
  # shellcheck disable=SC2329,SC2034
  systemctl() { return 1; }
  # shellcheck disable=SC2329,SC2034
  say() { :; }
  # shellcheck disable=SC2034
  BASE="$sw_base" WW_VERSION="v1.5.42" C_CY="" C_YE="" C_GR="" C_RST=""
  # 2) Switch back from reality=off to reality=on with fresh.test
  # shellcheck disable=SC2329
  ask() {
    case "$1" in
      *"Switch to reverse-reality"*) printf '1' ;;
      *"New SNI domain"*)            printf 'fresh.test' ;;
      *)                             printf '%s' "$2" ;;
    esac
  }
  change_tunnel_layers t1
)
if grep -q '"RealityServer"' "$sw_base/t1/nodes.json" \
   && grep -q '"address": "198.51.100.77"' "$sw_base/t1/nodes.json" \
   && ! grep -q '"EncryptionServer"' "$sw_base/t1/nodes.json" \
   && grep -qx 'reality=on' "$sw_base/t1/install.conf" \
   && grep -qx 'sni=fresh.test' "$sw_base/t1/install.conf" \
   && grep -qx 'cover=198.51.100.77:443' "$sw_base/t1/install.conf"; then
  ok "change_tunnel_layers switches reality=off -> reality=on and resolves new cover IP"
else
  bad "change_tunnel_layers failed reality=off -> reality=on"
fi

# a direct tunnel (hub and clients: no ReverseServer/ReverseClient) is refused by adoption
# up front, and a reverse pair still passes
eval "$(sed -n '/^has_reverse_nodes() /p' ww-install.sh)"
printf '{"nodes":[{"name":"edge-in","type":"TcpListener","next":"d"},{"name":"d","type":"EncryptionServer","next":"s"},{"name":"s","type":"Socks5Server","next":"x"},{"name":"x","type":"TcpConnector"}]}\n' > "$tmp/direct_hub.json"
printf '{"nodes":[{"name":"local-in","type":"TcpListener","next":"e"},{"name":"e","type":"EncryptionClient","next":"c"},{"name":"c","type":"TcpConnector"}]}\n' > "$tmp/direct_cli.json"
printf '{"nodes":[{"name":"r","type": "ReverseServer"},{"name":"u","type":"TcpListener"}]}\n' > "$tmp/rev_entry.json"
printf '{"nodes":[{"name":"r","type":"ReverseClient"}]}\n' > "$tmp/rev_ex.json"
af_fn=$(sed -n '/^adopt_foreign() {/,/^}/p' ww-install.sh)
# shellcheck disable=SC2016  # the literal $f is the text being looked for
if ! has_reverse_nodes "$tmp/direct_hub.json" && ! has_reverse_nodes "$tmp/direct_cli.json" \
   && has_reverse_nodes "$tmp/rev_entry.json" && has_reverse_nodes "$tmp/rev_ex.json" \
   && [[ "$af_fn" == *'has_reverse_nodes "$f"'* ]]; then
  ok "adoption refuses direct tunnels up front and still takes reverse pairs"
else bad "has_reverse_nodes / adopt_foreign guard"; fi

printf 'reality cover check\n'
if [ -n "$PY" ] && command -v openssl >/dev/null 2>&1; then
  cv="$tmp/cov"; mkdir -p "$cv/bin"
  printf '#!/bin/sh\nexec "%s" "$@"\n' "$PY" > "$cv/bin/python3"; chmod +x "$cv/bin/python3"
  # shellcheck disable=SC2031  # PATH here is the outer shell's; the earlier change was in a subshell
  cvpath="$cv/bin:$PATH"
  ( cd "$cv" \
    && MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=test-ca" \
         -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    && MSYS_NO_PATHCONV=1 openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=cover.test" \
    && printf 'subjectAltName=DNS:cover.test\nbasicConstraints=CA:FALSE\n' > leaf.ext \
    && openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem -days 2 -extfile leaf.ext ) >/dev/null 2>&1
  cat > "$cv/srv.py" <<'SRV'
import socket, ssl, sys
port, mode, here = int(sys.argv[1]), sys.argv[2], sys.argv[3]
ctx = None
if mode != "plain":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(here + "/leaf.pem", here + "/leaf.key")
    if mode == "tls12":
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(8)
while True:
    c, _ = s.accept()
    try:
        c.settimeout(5)
        if ctx is None:
            c.sendall(b"SSH-2.0-notls\r\n")
        else:
            ctx.wrap_socket(c, server_side=True).close()
            continue
    except Exception:
        pass
    c.close()
SRV
  if [ -f "$cv/leaf.pem" ]; then
    cp0=$((31000 + RANDOM % 8000)); cp1=$((cp0 + 1)); cp2=$((cp0 + 2)); cp3=$((cp0 + 3))
    "$PY" "$cv/srv.py" "$cp1" tls13 "$cv" >/dev/null 2>&1 & s1=$!
    "$PY" "$cv/srv.py" "$cp2" tls12 "$cv" >/dev/null 2>&1 & s2=$!
    "$PY" "$cv/srv.py" "$cp3" plain "$cv" >/dev/null 2>&1 & s3=$!
    sleep 2
    cc() { PATH="$cvpath" bash ww-install.sh --check-cover "$@" </dev/null 2>&1; }   # trusted only when SSL_CERT_FILE says so
    o_closed=$(cc --cover "127.0.0.1:$cp0" --sni cover.test) && r_closed=0 || r_closed=$?
    o_good=$(SSL_CERT_FILE="$cv/ca.pem" cc --cover "127.0.0.1:$cp1" --sni cover.test) && r_good=0 || r_good=$?
    o_name=$(SSL_CERT_FILE="$cv/ca.pem" cc --cover "127.0.0.1:$cp1" --sni other.test) && r_name=0 || r_name=$?
    o_unk=$(cc --cover "127.0.0.1:$cp1" --sni cover.test) && r_unk=0 || r_unk=$?
    o_unkname=$(cc --cover "127.0.0.1:$cp1" --sni other.test) && r_unkname=0 || r_unkname=$?
    o_12=$(SSL_CERT_FILE="$cv/ca.pem" cc --cover "127.0.0.1:$cp2" --sni cover.test) && r_12=0 || r_12=$?
    o_plain=$(SSL_CERT_FILE="$cv/ca.pem" cc --cover "127.0.0.1:$cp3" --sni cover.test) && r_plain=0 || r_plain=$?
    kill "$s1" "$s2" "$s3" 2>/dev/null; wait "$s1" "$s2" "$s3" 2>/dev/null
    if [ "$r_closed" = 1 ] && printf '%s' "$o_closed" | grep -q 'cannot connect'; then ok "cover check: a closed port is a problem"
    else bad "cover check closed: rc=$r_closed $o_closed"; fi
    if [ "$r_good" = 0 ] && printf '%s' "$o_good" | grep -q 'TLSv1.3' && printf '%s' "$o_good" | grep -q 'valid for cover.test' && ! printf '%s' "$o_good" | grep -q 'problem'; then
      ok "cover check: TLS 1.3 with a valid certificate for the SNI passes"
    else bad "cover check good: rc=$r_good $o_good"; fi
    if [ "$r_name" = 1 ] && printf '%s' "$o_name" | grep -q 'problem cert'; then ok "cover check: a certificate that is not valid for the SNI is a problem"
    else bad "cover check wrong name: rc=$r_name $o_name"; fi
    if [ "$r_unk" = 0 ] && printf '%s' "$o_unk" | grep -q 'warning cert' && printf '%s' "$o_unk" | grep -q 'name cover.test and the dates are fine'; then
      ok "cover check: an issuer this box does not know is only a warning when the name fits"
    else bad "cover check unknown issuer: rc=$r_unk $o_unk"; fi
    if [ "$r_unkname" = 1 ] && printf '%s' "$o_unkname" | grep -q 'problem cert'; then ok "cover check: an unknown issuer does not hide a wrong name"
    else bad "cover check unknown issuer + wrong name: rc=$r_unkname $o_unkname"; fi
    if [ "$r_12" = 0 ] && printf '%s' "$o_12" | grep -q 'warning tls: TLSv1.2'; then ok "cover check: TLS 1.2 only is a warning"
    else bad "cover check tls 1.2: rc=$r_12 $o_12"; fi
    if [ "$r_plain" = 1 ] && printf '%s' "$o_plain" | grep -q 'problem tls'; then ok "cover check: a site that is not TLS is a problem"
    else bad "cover check plain tcp: rc=$r_plain $o_plain"; fi
  else skip "cover check (could not generate a test certificate)"; fi

  # --check-cover on this box's tunnels: only entry-side Reality ones have a cover to test
  cb="$tmp/covbase"; mkdir -p "$cb/en" "$cb/ex" "$cb/plain" "$cb/old"
  printf 'role=entry\nreality=on\n' > "$cb/old/install.conf"   # written before cover= was recorded
  printf 'role=entry\nreality=on\ncover=127.0.0.1:1\nsni=cover.test\n' > "$cb/en/install.conf"
  printf 'role=exit\nreality=on\ncover=127.0.0.1:1\nsni=cover.test\n' > "$cb/ex/install.conf"
  printf 'role=entry\nreality=off\n' > "$cb/plain/install.conf"
  o_all=$(WW_BASE="$cb" PATH="$cvpath" bash ww-install.sh --check-cover </dev/null 2>&1) && r_all=0 || r_all=$?
  o_ex=$(WW_BASE="$cb" PATH="$cvpath" bash ww-install.sh --check-cover --name ex </dev/null 2>&1) && r_ex=0 || r_ex=$?
  o_none=$(WW_BASE="$tmp/nonexistent-base" bash ww-install.sh --check-cover </dev/null 2>&1) && r_none=0 || r_none=$?
  if [ "$r_all" = 1 ] && printf '%s' "$o_all" | grep -q 'tunnel en: cover' && ! printf '%s' "$o_all" | grep -q 'tunnel ex' && ! printf '%s' "$o_all" | grep -q 'tunnel plain' \
     && printf '%s' "$o_all" | grep -q 'tunnel old: no cover or SNI recorded' \
     && [ "$r_ex" = 0 ] && printf '%s' "$o_ex" | grep -q 'not an entry-side Reality tunnel' \
     && [ "$r_none" = 0 ] && printf '%s' "$o_none" | grep -q 'no Reality tunnel on this box'; then
    ok "--check-cover looks only at entry-side Reality tunnels"
  else bad "--check-cover tunnels: all=[$r_all] ex=[$r_ex] none=[$r_none] $o_all"; fi
  cat > "$cv/adopt_t.sh" <<'AT'
eval "$(sed -n '/^cover_check() {/,/^}/p;/^adopt_cover_check() {/,/^}/p' "$1")"
say() { printf '%s\n' "$*"; }; ask() { printf '%s' "$2"; }; C_GR="" C_YE="" C_RE="" C_RST=""
adopt_cover_check "127.0.0.1:1" "cover.test"; echo "asked=[$ASKED_SNI]"
adopt_cover_check "127.0.0.1:1" ""; echo "asked=[$ASKED_SNI]"
AT
  o_ad=$(PATH="$cvpath" bash "$cv/adopt_t.sh" ww-install.sh </dev/null 2>&1)
  if printf '%s\n' "$o_ad" | grep -q 'checking the cover 127.0.0.1:1 (SNI cover.test)' && printf '%s\n' "$o_ad" | grep -q 'asked=\[\]' \
     && printf '%s\n' "$o_ad" | grep -q 'checking the cover 127.0.0.1:1 (SNI cover.example.com)' && printf '%s\n' "$o_ad" | grep -q 'asked=\[cover.example.com\]'; then
    ok "adoption checks the cover it finds and remembers an SNI it had to ask for"
  else bad "adopt_cover_check: $o_ad"; fi
else skip "cover check (needs python and openssl)"; fi
# shellcheck disable=SC2016  # the literal text of the call is what is looked for
if [[ "$af_fn" == *'adopt_cover_check "$v_cover" "$v_sni"'* ]] \
   && [[ "$af_fn" == *'sni=${asked_sni[i]:-'* ]]; then
  ok "adopt_foreign checks each entry-side Reality chain and records the SNI it asked for"
else bad "adopt_foreign does not call adopt_cover_check / record the SNI"; fi
# the install flow checks raw/ping prerequisites (when not --dry-run) before cover_gate, and cover_gate before preflight
if sed -n '/^run_flow() {/,/^}/p' ww-install.sh | awk '/dry_print/{d=NR} /check_raw_prereqs/{r=NR} /cover_gate/{g=NR} /preflight/{p=NR} END{exit !(d && r && g && p && d < r && r < g && g < p)}'; then
  ok "run_flow checks raw prereqs before cover_gate and cover before preflight"
else bad "run_flow ordering of dry_print / check_raw_prereqs / cover_gate / preflight is broken"; fi

printf 'regression checks\n'
# 1. strict IPv4, port, and proto validation
if (
  eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_port() {/,/^}/p;/^valid_proto() {/,/^}/p' ww-install.sh)"
  is_ipv4 "0.0.0.0" && ! is_ipv4 $'1.2.3.4\nevil' && ! is_ipv4 "1.2.3.4." && ! is_ipv4 "010.0.0.1" \
    && is_port "443" && ! is_port "0808" \
    && valid_proto "0" && valid_proto "50" && ! valid_proto "050"
); then
  ok "validators reject newlines, trailing dots, and leading zeros"
else
  bad "validator regression"
fi

# 3. ask_service_ports parses users:host:port
sp_res=$(
  eval "$(sed -n '/^is_port() {/,/^}/p;/^ask_service_ports() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329,SC2034
  die() { exit 1; }
  # shellcheck disable=SC2329,SC2034
  ask() { printf '443:10.0.0.5:8443'; }
  role=exit users_port="" exit_target="" users_addr=""
  ask_service_ports
  printf '%s|%s' "$users_port" "$exit_target"
)
if [ "$sp_res" = "443|10.0.0.5:8443" ]; then ok "ask_service_ports parses users:host:port"
else bad "ask_service_ports parsed: $sp_res"; fi

# 4. preload_existing_tunnel clears incompatible raw fields on carrier switch and keeps encrypt=on on --reality off
pl_base="$tmp/plb"; mkdir -p "$pl_base/r1"
printf 'slug=r1\nindex=0\ntun=wwesp0\nnet=10.10.10\nrole=entry\npeer=203.0.113.9\nport=4410\ncarrier=raw\nproto=50\nssrc=192.0.2.25\nsdst=192.0.2.50\npkt_encrypt=on\nmtu=1340\npass=abc123\nlocal_ip=198.51.100.7\nusers_port=21112\nexit_target=127.0.0.1:21112\nreality=off\nencrypt=on\n' > "$pl_base/r1/install.conf"
pl_tcp=$(WW_BASE="$pl_base" bash ww-install.sh --name r1 --carrier tcp --dry-run </dev/null 2>&1) || pl_rc1=$?
pl_off=$(WW_BASE="$pl_base" bash ww-install.sh --name r1 --reality off --dry-run </dev/null 2>&1) || pl_rc2=$?
if [ "${pl_rc1:-0}" = 0 ] && printf '%s\n' "$pl_tcp" | grep -q '"TcpListener"' \
   && [ "${pl_rc2:-0}" = 0 ] && printf '%s\n' "$pl_off" | grep -q '"EncryptionServer"' && printf '%s\n' "$pl_off" | grep -q 'encrypt=on'; then
  ok "preload_existing_tunnel handles carrier switch and preserves encrypt=on on --reality off"
else bad "preload_existing_tunnel: tcp_rc=${pl_rc1:-0} off_rc=${pl_rc2:-0}"; fi

# 5. entry/esp binds peers_inbound to $NET.1 instead of 0.0.0.0
if grep -A2 '"name": "peers_inbound"' "$tmp/entry-esp.json" | grep -q '"address": "10\.10\.10\.1"'; then
  ok "entry/esp peers_inbound binds to TUN address 10.10.10.1"
else bad "entry/esp peers_inbound did not bind to TUN address"; fi

# 6. --pkt-encrypt on with --mtu 1380 saves mtu=1380 and keeps --mtu 1380 in pairing_cmd
pe_chk=$(
  eval "$(sed -n '/^is_ipv6() {/,/^}/p;/^expand_ipv6() {/,/^}/p;/^is_private6() {/,/^}/p;/^detect_local_ip6() {/,/^}/p;/^detect_peer_local_ip() {/,/^}/p;/^is_raw() /p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^default_mtu() {/,/^}/p;/^proto_label() {/,/^}/p;/^carrier_arg() {/,/^}/p;/^write_state() {/,/^}/p;/^pairing_cmd() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2034
  DIR="$tmp/pechk" SLUG=pe1 INDEX=0 TUN=wwesp0 NET=10.10.10 role=entry peer=203.0.113.9 port=4415 kind=raw proto=50 \
  ssrc="" sdst="" pass=abc123 local_ip=198.51.100.7 users_port=21112 users_addr=127.0.0.1 exit_target=127.0.0.1:21112 \
  cover=192.0.2.85:443 sni=cover.example.com reality=off encrypt=off pkt_encrypt=on opaque="" workers="" MTU=1380 \
  bench=0 BENCH_MB=20 installed_ww_version=v1.5.42 WW_VERSION=v1.5.42 bin_sha=x
  mkdir -p "$DIR"
  write_state
  pairing_cmd
)
if grep -qx 'mtu=1380' "$tmp/pechk/install.conf" && printf '%s' "$pe_chk" | grep -q -- '--mtu 1380'; then
  ok "--pkt-encrypt on --mtu 1380 preserves explicit MTU 1380 in install.conf and pairing_cmd"
else bad "--pkt-encrypt on --mtu 1380 lost MTU 1380: [$pe_chk]"; fi

# 7. ww-watchdog raw probe distinguishes Connection refused from unreachable/error
mkdir -p "$fx/wbase/rraw" "$fx/rwstub"
printf 'role=exit\ncarrier=raw\npeer=203.0.113.9\nport=4053\nnet=172.31.90\ntun=wwesp0\n' > "$fx/wbase/rraw/install.conf"
cp "$fx/wstub/systemctl" "$fx/wstub/date" "$fx/wstub/ss" "$fx/rwstub/"
printf '#!/bin/sh\necho "2: wwesp0    inet 172.31.90.2/24 scope global wwesp0"\n' > "$fx/rwstub/ip"
cat > "$fx/rwstub/timeout" <<'STUB'
#!/bin/sh
if [ "${WD_REFUSE:-0}" = 1 ]; then
  echo "bash: /dev/tcp/172.31.90.1/9: Connection refused" >&2
  exit 1
fi
echo "bash: connect: Network is unreachable" >&2
exit 1
STUB
chmod +x "$fx/rwstub/ip" "$fx/rwstub/timeout"
rm -f "$fx"/wrun/rraw.*
# shellcheck disable=SC2031
WD_REFUSE=0 WDNOW="$fx/now" PATH="$fx/rwstub:$PATH" bash "$fx/ww-watchdog" rraw >/dev/null 2>&1 || true
r_unreach=$(sed -n 's/^status=//p' "$fx/wrun/rraw.health")
# shellcheck disable=SC2031
WD_REFUSE=1 WDNOW="$fx/now" PATH="$fx/rwstub:$PATH" bash "$fx/ww-watchdog" rraw >/dev/null 2>&1 || true
r_refused=$(sed -n 's/^status=//p' "$fx/wrun/rraw.health")
if [ "$r_unreach" = unhealthy ] && [ "$r_refused" = healthy ]; then
  ok "watchdog raw probe treats Connection refused as healthy and unreachable as unhealthy"
else bad "watchdog raw probe: unreach=$r_unreach refused=$r_refused"; fi

# 8. apply_cover updates custom RealityServer destination, fails on missing node, and restores install.conf on rollback
ac_base="$tmp/acb"; mkdir -p "$ac_base/c1" "$ac_base/c2" "$ac_base/c3"
printf 'slug=c1\nrole=entry\nreality=on\n' > "$ac_base/c1/install.conf"
printf '{"nodes":[{"name":"rel","type":"RealityServer","settings":{"destination":"custom-cov"}},{"name":"custom-cov","type":"TcpConnector","settings":{"address":"1.1.1.1","port":443}}]}\n' > "$ac_base/c1/nodes.json"
printf 'slug=c2\nrole=entry\nreality=on\n' > "$ac_base/c2/install.conf"
printf '{"nodes":[{"name":"x","type":"TcpListener","settings":{}}]}\n' > "$ac_base/c2/nodes.json"
cp "$ac_base/c1/install.conf" "$ac_base/c3/install.conf"
cp "$ac_base/c1/nodes.json" "$ac_base/c3/nodes.json"
(
  eval "$(sed -n '/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^apply_cover() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329,SC2034
  say() { :; }
  # shellcheck disable=SC2329
  die() { exit 9; }
  # shellcheck disable=SC2329,SC2034
  systemctl() { [ "$1" = is-active ] && [ "${AC_ACTIVE:-0}" = 1 ]; }
  # shellcheck disable=SC2034
  BASE="$ac_base" C_GR="" C_YE="" C_RST=""
  apply_cover c1 "198.51.100.88:8443" "cust.test"
)
ac_bad_rc=0
(
  eval "$(sed -n '/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^apply_cover() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329,SC2034
  say() { :; }
  # shellcheck disable=SC2329
  die() { exit 9; }
  # shellcheck disable=SC2329,SC2034
  systemctl() { return 1; }
  # shellcheck disable=SC2034
  BASE="$ac_base" C_GR="" C_YE="" C_RST=""
  apply_cover c2 "198.51.100.88:443" "cust.test"
) || ac_bad_rc=$?
ac_rb_rc=0
(
  eval "$(sed -n '/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^apply_cover() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329,SC2034
  say() { :; }
  # shellcheck disable=SC2329
  die() { exit 9; }
  # shellcheck disable=SC2329,SC2034
  systemctl() { if [ "$1" = is-active ]; then echo active; return 0; fi; return 1; }
  # shellcheck disable=SC2034
  BASE="$ac_base" C_GR="" C_YE="" C_RST=""
  apply_cover c3 "198.51.100.88:443" "cust.test"
) || ac_rb_rc=$?
if grep -q '"address": "198.51.100.88"' "$ac_base/c1/nodes.json" && grep -q '8443' "$ac_base/c1/nodes.json" \
   && grep -qx 'cover=198.51.100.88:8443' "$ac_base/c1/install.conf" \
   && [ "$ac_bad_rc" = 9 ] && [ "$ac_rb_rc" = 9 ] \
   && grep -q '"address":"1.1.1.1"' "$ac_base/c3/nodes.json" \
   && ! grep -q '^sni=' "$ac_base/c3/install.conf" && ! grep -q '^cover=' "$ac_base/c3/install.conf"; then
  ok "apply_cover handles custom destination, missing nodes, and full install.conf rollback"
else bad "apply_cover regression: bad_rc=$ac_bad_rc rb_rc=$ac_rb_rc"; fi

# 9. adopt_analyze_py reads public peer from tun-first raw_exit (--pkt-encrypt on)
if [ -n "$PY" ]; then
  bash ww-install.sh exit --carrier esp --pkt-encrypt on --peer 203.0.113.9 --port 4415 --pass abc123 \
    --local-ip 198.51.100.7 --reality off --encrypt off --name pke --dry-run </dev/null 2>&1 \
    | awk '/nodes.json ---/{f=1;next} /^----- /{f=0} f' > "$tmp/ex-pke.json"
  if "$PY" -I "$tmp/an.py" "$tmp/ex-pke.json" "$tmp/a_pke" 2>/dev/null \
     && grep -qx "v_peer=203\.0\.113\.9" "$tmp/a_pke/chain-1.env"; then
    ok "adopt_analyze_py extracts public peer from tun-first pkt-encrypt exit chain"
  else bad "adopt_analyze_py tun-first peer: $(grep '^v_peer=' "$tmp/a_pke/chain-1.env" 2>/dev/null || true)"; fi
fi

# 10. resolve_domain_ip has no built-in fallback
if (
  eval "$(sed -n '/^resolve_domain_ip() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329
  lookup_ipv4() { return 1; }
  # shellcheck disable=SC2329
  die() { exit 9; }
  ! ( resolve_domain_ip cover.example.com >/dev/null 2>&1 )
); then
  ok "resolve_domain_ip dies on an unresolvable name"
else
  bad "resolve_domain_ip fallback regression"
fi

# 11. --upgrade --dry-run survives a tunnel with malformed core.json
ufx="$tmp/ufx"; mkdir -p "$ufx/base/badc" "$ufx/base/goodc" "$ufx/units"
printf 'role=entry\ncarrier=tcp\nworkers=1\nww_version=v1.5.42\nbin_sha=x\n' > "$ufx/base/badc/install.conf"
printf '{"nodes":[{"name":"x","type":"TcpListener","settings":{}}]}\n' > "$ufx/base/badc/nodes.json"
printf '{invalid json\n' > "$ufx/base/badc/core.json"
printf 'role=entry\ncarrier=tcp\nworkers=1\nww_version=v1.5.42\nbin_sha=x\n' > "$ufx/base/goodc/install.conf"
printf '{"nodes":[{"name":"x","type":"TcpListener","settings":{}}]}\n' > "$ufx/base/goodc/nodes.json"
printf '{"misc":{"workers":1,"try-enabling-bbr":false},"log":{"path":"log/"}}\n' > "$ufx/base/goodc/core.json"
printf '#!/bin/sh\necho "Waterwall version 1.5.42"\n' > "$ufx/bin"; chmod +x "$ufx/bin"
uo=$(WW_BASE="$ufx/base" WW_BIN="$ufx/bin" WW_UNITDIR="$ufx/units" bash ww-install.sh --upgrade --dry-run </dev/null 2>&1) || true
if printf '%s\n' "$uo" | grep -q 'badc: .*invalid JSON' && printf '%s\n' "$uo" | grep -q 'goodc ('; then
  ok "--upgrade survives malformed core.json on one tunnel and continues to others"
else bad "--upgrade aborted on malformed core.json: $uo"; fi

# 12. detect_local_ip handles 'default dev eth0 scope link' and skips private first global IP
dl_ip=$(
  eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_private() {/,/^}/p;/^detect_local_ip() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329
  ip() {
    case "$*" in
      *"route get"*) echo "1.1.1.1 dev eth0 src 10.0.0.5" ;;
      *"route show default"*) echo "default dev eth0 scope link" ;;
      *"addr show scope global dev eth0"*) printf '2: eth0    inet 10.0.0.5/24 scope global eth0\n2: eth0    inet 198.51.100.42/24 scope global eth0\n' ;;
    esac
  }
  detect_local_ip
)
if [ "$dl_ip" = "198.51.100.42" ]; then ok "detect_local_ip handles dev-only default route and skips private global IPs"
else bad "detect_local_ip returned: [$dl_ip]"; fi

# 13. count_links anchors IP matching instead of substring matching
cl_n=$(
  eval "$(sed -n '/^is_ipv6() {/,/^}/p;/^expand_ipv6() {/,/^}/p;/^is_udp_kind() /p;/^count_links() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329
  ss() { printf 'ESTAB 0 0 198.51.100.1:4053 11.2.3.4:50000\nESTAB 0 0 [::ffff:198.51.100.1]:4053 [::ffff:1.2.3.4]:50001\n'; }
  # shellcheck disable=SC2034
  kind=tcp role=exit peer=1.2.3.4 port=4053 NET=""
  count_links
)
if [ "$cl_n" = 1 ]; then ok "count_links anchors IP prefix (ignores 11.2.3.4, matches ::ffff:1.2.3.4)"
else bad "count_links anchored match failed: got [$cl_n]"; fi

# 14. dup_report ignores tunnels missing tun= and net=
dr_base="$tmp/drb"; mkdir -p "$dr_base/d1" "$dr_base/d2"
printf 'carrier=raw\n' > "$dr_base/d1/install.conf"
printf 'carrier=raw\n' > "$dr_base/d2/install.conf"
dr_out=$(
  eval "$(sed -n '/^conf_get() /p;/^tunnels_list() {/,/^}/p;/^dup_report() {/,/^}/p' ww-install.sh)"
  # shellcheck disable=SC2329
  say() { printf '%s\n' "$*"; }
  # shellcheck disable=SC2034
  BASE="$dr_base" C_YE="" C_RST=""
  dup_report 2>&1 || true
)
if [ -z "$dr_out" ]; then ok "dup_report ignores missing tun/net keys"
else bad "dup_report false positive: $dr_out"; fi

# 15. --local-ip validated on tcp and --bench forces users_addr=127.0.0.1
lip_bad=0
bash ww-install.sh entry --carrier tcp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz \
  --local-ip not-an-ip --reality off --encrypt off --dry-run </dev/null >/dev/null 2>&1 || lip_bad=$?
bench_ua=$(bash ww-install.sh entry --carrier tcp --peer 203.0.113.9 --pass abc123 --bench \
  --users-addr 0.0.0.0 --dry-run </dev/null 2>&1 | grep -A1 '"users_inbound"' | grep -o '"address": "[^"]*"' || true)
if [ "$lip_bad" != 0 ] && [ "$bench_ua" = '"address": "127.0.0.1"' ]; then
  ok "--local-ip validated for tcp and --bench forces users_addr=127.0.0.1"
else bad "local-ip/bench regression: lip_bad=$lip_bad bench_ua=[$bench_ua]"; fi

# 16. --upgrade --bin PATH --dry-run previews --bin version instead of WW_VERSION
ubx="$tmp/ubx"; mkdir -p "$ubx/base/t1" "$ubx/units"
printf 'role=entry\ncarrier=tcp\nworkers=1\nww_version=v1.5.2\nbin_sha=x\n' > "$ubx/base/t1/install.conf"
printf '{"nodes":[{"name":"x","type":"TcpListener","settings":{}}]}\n' > "$ubx/base/t1/nodes.json"
printf '{"misc":{"workers":1,"try-enabling-bbr":false},"log":{"path":"log/"}}\n' > "$ubx/base/t1/core.json"
printf '#!/bin/sh\necho "Waterwall version 1.5.2"\n' > "$ubx/curbin"
printf '#!/bin/sh\necho "Waterwall version 1.5.3"\n' > "$ubx/newbin"
chmod +x "$ubx/curbin" "$ubx/newbin"
ub_out=$(WW_BASE="$ubx/base" WW_BIN="$ubx/curbin" WW_UNITDIR="$ubx/units" bash ww-install.sh --upgrade --bin "$ubx/newbin" --dry-run </dev/null 2>&1) || true
if printf '%s\n' "$ub_out" | grep -q 'binary   : 1.5.2 -> v1.5.3 (from '; then
  ok "--upgrade --bin PATH --dry-run previews --bin release"
else bad "--upgrade --bin --dry-run preview: $ub_out"; fi

# 18-21. Reality <-> non-Reality conversion preserves live ports, multi-port listeners, port ranges, and port 0
if [ -n "$PY" ]; then
  # 18. change_tunnel_layers preserves live nodes.json ports across on -> off -> on (both entry & exit)
  pp_base="$tmp/ppb"; mkdir -p "$pp_base/en" "$pp_base/ex"
  printf 'slug=en\nrole=entry\npeer=203.0.113.9\nport=2053\ncarrier=tcp\npass=abc123\nlocal_ip=198.51.100.7\nusers_port=21112\nexit_target=127.0.0.1:21112\ncover=192.0.2.85:443\nsni=cover.example.com\nreality=on\nencrypt=off\n' > "$pp_base/en/install.conf"
  cat > "$pp_base/en/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "peers_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 8446, "nodelay": true, "whitelist": ["203.0.113.9/32"] }, "next": "reality-server" },
    { "name": "reality-server", "type": "RealityServer", "settings": { "destination": "dest-visitor", "password": "abc123" }, "next": "reverse_server" },
    { "name": "reverse_server", "type": "ReverseServer", "settings": {}, "next": "bridge_reverse_side" },
    { "name": "bridge_reverse_side", "type": "Bridge", "settings": { "pair": "bridge_user_side" } },
    { "name": "bridge_user_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_side" } },
    { "name": "users_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 8445, "nodelay": true }, "next": "bridge_user_side" },
    { "name": "dest-visitor", "type": "TcpConnector", "settings": { "address": "192.0.2.85", "port": 443, "nodelay": true } }
] }
JSON
  printf 'slug=ex\nrole=exit\npeer=198.51.100.7\nport=2053\ncarrier=tcp\npass=abc123\nlocal_ip=203.0.113.9\nusers_port=21112\nexit_target=127.0.0.1:21112\nsni=cover.example.com\nreality=on\nencrypt=off\n' > "$pp_base/ex/install.conf"
  cat > "$pp_base/ex/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "outbound_to_local_service", "type": "TcpConnector", "settings": { "address": "127.0.0.1", "port": 443, "nodelay": true } },
    { "name": "bridge_local_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_client_side" }, "next": "outbound_to_local_service" },
    { "name": "bridge_reverse_client_side", "type": "Bridge", "settings": { "pair": "bridge_local_side" }, "next": "reverse_client" },
    { "name": "reverse_client", "type": "ReverseClient", "settings": { "minimum-unused": 64 }, "next": "reality-client" },
    { "name": "reality-client", "type": "RealityClient", "settings": { "sni": "cover.example.com", "verify": true, "password": "abc123" }, "next": "tcp_to_entry" },
    { "name": "tcp_to_entry", "type": "TcpConnector", "settings": { "address": "198.51.100.7", "port": 8447, "nodelay": true } }
] }
JSON
  run_layers_switch() {
    local tgt=$1 mode=$2
    (
      eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_ipv6() {/,/^}/p;/^expand_ipv6() {/,/^}/p;/^is_private6() {/,/^}/p;/^detect_local_ip6() {/,/^}/p;/^detect_peer_local_ip() {/,/^}/p;/^ip_cidr() /p;/^listen_bind() /p;/^url_host() /p;/^is_port() {/,/^}/p;/^is_raw() /p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^is_udp_kind() /p;/^default_mtu() {/,/^}/p;/^core_mtu() /p;/^core_json() {/,/^unit_file() {/p;/^valid_hostport() {/,/^}/p;/^check_hostport() {/,/^}/p;/^reset_state() {/,/^}/p;/^read_conf() {/,/^}/p;/^load_tunnel() {/,/^}/p;/^write_state() {/,/^}/p;/^proto_label() {/,/^}/p;/^carrier_arg() {/,/^}/p;/^pairing_cmd() {/,/^}/p;/^pairing() {/,/^}/p;/^peer_update_hint() {/,/^}/p;/^layer_pairing() {/,/^}/p;/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^read_nodes_ports() {/,/^}/p;/^preserve_nodes_ports() {/,/^}/p;/^prompt_new_cover() {/,/^}/p;/^has_custom_nodes() {/,/^}/p;/^change_tunnel_layers() {/,/^}/p' ww-install.sh | grep -v '^unit_file() {')"
      # shellcheck disable=SC2034
      BIN="$tmp/no-such-binary"
      # shellcheck disable=SC2329,SC2034
      lookup_ipv4() { printf '198.51.100.77'; }
      # shellcheck disable=SC2329,SC2034
      resolve_domain_ip() { printf '198.51.100.77'; }
      # shellcheck disable=SC2329,SC2034
      cover_check() { COVER_WARN=0; return 0; }
      # shellcheck disable=SC2329,SC2034
      systemctl() { return 1; }
      # shellcheck disable=SC2329,SC2034
      say() { printf '%s\n' "$*"; }
      # shellcheck disable=SC2034
      BASE="$pp_base" WW_VERSION="v1.5.42" C_CY="" C_YE="" C_GR="" C_RST=""
      if [ "$mode" = off ]; then
        # shellcheck disable=SC2329
        ask() {
          case "$1" in
            *"Switch to reverse-non-reality"*) printf '2' ;;
            *"Add an encryption layer"*)       printf 'y' ;;
            *"Continue?"*)                     printf 'CUSTOM_PROMPT_TRIGGERED' ;;
            *)                                 printf '%s' "$2" ;;
          esac
        }
      else
        # shellcheck disable=SC2329
        ask() {
          case "$1" in
            *"Switch to reverse-reality"*) printf '1' ;;
            *"New SNI domain"*)            printf 'fresh.test' ;;
            *"Continue?"*)                 printf 'CUSTOM_PROMPT_TRIGGERED' ;;
            *)                             printf '%s' "$2" ;;
          esac
        }
      fi
      change_tunnel_layers "$tgt"
    )
  }
  en_off_out=$(run_layers_switch en off)
  en_off_ok=0
  "$PY" - "$pp_base/en/nodes.json" <<'CHK' && en_off_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["peers_inbound"]["settings"]["port"] == 8446
assert by["users_inbound"]["settings"] == {"address": "0.0.0.0", "port": 8445, "nodelay": True}
assert "enc-server" in by and "reality-server" not in by
CHK
  en_on_out=$(run_layers_switch en on)
  en_on_ok=0
  "$PY" - "$pp_base/en/nodes.json" <<'CHK' && en_on_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["peers_inbound"]["settings"]["port"] == 8446
assert by["users_inbound"]["settings"] == {"address": "0.0.0.0", "port": 8445, "nodelay": True}
assert "reality-server" in by and "enc-server" not in by
CHK
  ex_off_out=$(run_layers_switch ex off)
  ex_off_ok=0
  "$PY" - "$pp_base/ex/nodes.json" <<'CHK' && ex_off_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["tcp_to_entry"]["settings"]["port"] == 8447
assert by["outbound_to_local_service"]["settings"] == {"address": "127.0.0.1", "port": 443, "nodelay": True}
assert "enc-client" in by and "reality-client" not in by
CHK
  ex_on_out=$(run_layers_switch ex on)
  ex_on_ok=0
  "$PY" - "$pp_base/ex/nodes.json" <<'CHK' && ex_on_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["tcp_to_entry"]["settings"]["port"] == 8447
assert by["outbound_to_local_service"]["settings"] == {"address": "127.0.0.1", "port": 443, "nodelay": True}
assert "reality-client" in by and "enc-client" not in by
CHK
  if [ "$en_off_ok" = 1 ] && [ "$en_on_ok" = 1 ] && [ "$ex_off_ok" = 1 ] && [ "$ex_on_ok" = 1 ] \
     && grep -qx 'port=8446' "$pp_base/en/install.conf" \
     && grep -qx 'users_port=8445' "$pp_base/en/install.conf" \
     && grep -qx 'users_addr=0.0.0.0' "$pp_base/en/install.conf" \
     && grep -qx 'port=8447' "$pp_base/ex/install.conf" \
     && grep -qx 'exit_target=127.0.0.1:443' "$pp_base/ex/install.conf"; then
    ok "change_tunnel_layers preserves live nodes.json carrier/users/exit ports across on <-> off (both roles)"
  else
    bad "change_tunnel_layers port preservation: en=[$en_off_ok/$en_on_ok] ex=[$ex_off_ok/$ex_on_ok]"
  fi

  # 19. change_tunnel_layers preserves multi-port listeners, port ranges, and exit dynamic port 0
  mkdir -p "$pp_base/irm" "$pp_base/ex0"
  printf 'slug=irm\nrole=entry\npeer=203.0.113.9\nport=4410\ncarrier=tcp\npass=abc123\nlocal_ip=198.51.100.7\nusers_port=21112\nexit_target=127.0.0.1:21112\ncover=192.0.2.85:443\nsni=cover.example.com\nreality=on\nencrypt=off\n' > "$pp_base/irm/install.conf"
  cat > "$pp_base/irm/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "peers_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 4410, "nodelay": true, "whitelist": ["203.0.113.9/32"] }, "next": "reality-server" },
    { "name": "reality-server", "type": "RealityServer", "settings": { "destination": "dest-visitor", "password": "abc123" }, "next": "reverse_server" },
    { "name": "reverse_server", "type": "ReverseServer", "settings": {}, "next": "bridge_reverse_side" },
    { "name": "bridge_reverse_side", "type": "Bridge", "settings": { "pair": "bridge_user_side" } },
    { "name": "bridge_user_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_side" } },
    { "name": "users_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 443, "nodelay": true }, "next": "bridge_user_side" },
    { "name": "users_inbound_2", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": [2000, 2010], "nodelay": true }, "next": "bridge_user_side" },
    { "name": "dest-visitor", "type": "TcpConnector", "settings": { "address": "192.0.2.85", "port": 443, "nodelay": true } }
] }
JSON
  printf 'slug=ex0\nrole=exit\npeer=198.51.100.7\nport=4411\ncarrier=tcp\npass=abc123\nlocal_ip=203.0.113.9\nusers_port=21112\nexit_target=127.0.0.1:21112\nsni=cover.example.com\nreality=on\nencrypt=off\n' > "$pp_base/ex0/install.conf"
  cat > "$pp_base/ex0/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "outbound_to_local_service", "type": "TcpConnector", "settings": { "address": "127.0.0.1", "port": 0, "nodelay": true } },
    { "name": "bridge_local_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_client_side" }, "next": "outbound_to_local_service" },
    { "name": "bridge_reverse_client_side", "type": "Bridge", "settings": { "pair": "bridge_local_side" }, "next": "reverse_client" },
    { "name": "reverse_client", "type": "ReverseClient", "settings": { "minimum-unused": 64 }, "next": "reality-client" },
    { "name": "reality-client", "type": "RealityClient", "settings": { "sni": "cover.example.com", "verify": true, "password": "abc123" }, "next": "tcp_to_entry" },
    { "name": "tcp_to_entry", "type": "TcpConnector", "settings": { "address": "198.51.100.7", "port": 4411, "nodelay": true } }
] }
JSON
  irm_off_out=$(run_layers_switch irm off)
  irm_off_ok=0
  "$PY" - "$pp_base/irm/nodes.json" <<'CHK' && irm_off_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["users_inbound"]["settings"]["port"] == 443
assert by["users_inbound_2"]["settings"]["port"] == [2000, 2010]
assert by["users_inbound_2"]["next"] == "bridge_user_side"
CHK
  irm_on_ok=0
  run_layers_switch irm on >/dev/null && "$PY" - "$pp_base/irm/nodes.json" <<'CHK' && irm_on_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["users_inbound"]["settings"]["port"] == 443
assert by["users_inbound_2"]["settings"]["port"] == [2000, 2010]
assert by["users_inbound_2"]["next"] == "bridge_user_side"
CHK
  ex0_off_ok=0
  run_layers_switch ex0 off >/dev/null && "$PY" - "$pp_base/ex0/nodes.json" <<'CHK' && ex0_off_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["outbound_to_local_service"]["settings"] == {"address": "127.0.0.1", "port": 0, "nodelay": True}
CHK
  ex0_on_ok=0
  run_layers_switch ex0 on >/dev/null && "$PY" - "$pp_base/ex0/nodes.json" <<'CHK' && ex0_on_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["outbound_to_local_service"]["settings"] == {"address": "127.0.0.1", "port": 0, "nodelay": True}
CHK
  if [ "$irm_off_ok" = 1 ] && [ "$irm_on_ok" = 1 ] && [ "$ex0_off_ok" = 1 ] && [ "$ex0_on_ok" = 1 ]; then
    ok "change_tunnel_layers preserves multi-port listeners, port ranges, and exit port 0 without custom prompt failure"
  else
    bad "multi-port/range/port-0 preservation: irm=[$irm_off_ok/$irm_on_ok] ex0=[$ex0_off_ok/$ex0_on_ok] out=[$irm_off_out]"
  fi

  # 20. CLI --name <existing> --reality off|on preserves live nodes.json ports & ranges while explicit flags override
  cli_en=$(WW_BASE="$pp_base" bash ww-install.sh --name irm --reality off --encrypt on --dry-run </dev/null 2>&1)
  printf '%s\n' "$cli_en" | awk '/nodes.json ---/{f=1;next} /^----- /{f=0} f' > "$tmp/cli_en.json"
  cli_en_ok=0
  "$PY" - "$tmp/cli_en.json" <<'CHK' && cli_en_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["users_inbound"]["settings"]["port"] == 443
assert by["users_inbound_2"]["settings"]["port"] == [2000, 2010]
assert "enc-server" in by and "reality-server" not in by
CHK
  cli_ex0=$(WW_BASE="$pp_base" bash ww-install.sh --name ex0 --reality off --encrypt on --dry-run </dev/null 2>&1)
  cli_ex=$(WW_BASE="$pp_base" bash ww-install.sh --name ex --reality off --encrypt on --dry-run </dev/null 2>&1)
  cli_ovr=$(WW_BASE="$pp_base" bash ww-install.sh --name en --reality off --users-port 9999 --dry-run </dev/null 2>&1)
  if [ "$cli_en_ok" = 1 ] \
     && printf '%s\n' "$cli_ex0" | grep -q '"port": 0' \
     && printf '%s\n' "$cli_ex" | grep -q 'exit_target=127.0.0.1:443' \
     && printf '%s\n' "$cli_ovr" | grep -q 'users_addr=0.0.0.0 users_port=9999'; then
    ok "CLI --name <existing> --reality off preserves live nodes.json ports/ranges/port-0 and honors explicit overrides"
  else
    bad "CLI layer switch port preservation failed: cli_en_ok=[$cli_en_ok]"
  fi

  # 21. layer_pairing and update pairing_cmd omit --users-port/--exit; sync_edited_ports updates install.conf
  if ! printf '%s\n' "$en_off_out" "$en_on_out" "$ex_off_out" "$ex_on_out" | grep -qE -- '--users-port|--exit' \
     && printf '%s\n' "$en_off_out" | grep -q -- '--name en --reality off --encrypt on --pass abc123' \
     && printf '%s\n' "$en_on_out" | grep -q -- '--name en --reality on --encrypt off --pass abc123 --sni fresh.test'; then
    ok "layer_pairing emits layer flags without --users-port or --exit"
  else
    bad "layer_pairing leaked --users-port/--exit or missed flags"
  fi
  up_pair=$(
    eval "$(sed -n '/^is_ipv6() {/,/^}/p;/^expand_ipv6() {/,/^}/p;/^is_private6() {/,/^}/p;/^detect_local_ip6() {/,/^}/p;/^detect_peer_local_ip() {/,/^}/p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^default_mtu() {/,/^}/p;/^is_raw() /p;/^carrier_arg() {/,/^}/p;/^pairing_cmd() {/,/^}/p' ww-install.sh)"
    # shellcheck disable=SC2034
    SLUG=en local_ip=198.51.100.7 port=8446 kind=tcp proto="" sdst="" ssrc="" reality=off encrypt=on pkt_encrypt=off \
    pass=abc123 workers="" opaque="" MTU=1380 bench=0 BENCH_MB=20 NET="" users_port=8445 exit_target=127.0.0.1:8445 sni=cover.example.com \
    updating_existing=1 cli_set_users_port=0 cli_set_exit=0
    pairing_cmd
  )
  se_base="$tmp/sep"; mkdir -p "$se_base/s1"
  printf 'role=entry\nport=2053\nusers_port=21112\n' > "$se_base/s1/install.conf"
  cat > "$se_base/s1/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "peers_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 8446 }, "next": "reverse_server" },
    { "name": "reverse_server", "type": "ReverseServer", "settings": {}, "next": "bridge_reverse_side" },
    { "name": "bridge_reverse_side", "type": "Bridge", "settings": { "pair": "bridge_user_side" } },
    { "name": "bridge_user_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_side" } },
    { "name": "users_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 8445 }, "next": "bridge_user_side" }
] }
JSON
  (
    eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_port() {/,/^}/p;/^valid_hostport() {/,/^}/p;/^conf_set() /p;/^read_nodes_ports() {/,/^}/p;/^sync_edited_ports() {/,/^}/p' ww-install.sh)"
    # shellcheck disable=SC2329,SC2034
    say() { :; }
    # shellcheck disable=SC2034
    DIR="$se_base/s1" role=entry port=2053 users_port=21112 users_addr=127.0.0.1 exit_target="" NP_PORT="" NP_USERS_PORT="" NP_USERS_ADDR="" NP_EXIT=""
    sync_edited_ports "$se_base/s1/nodes.json"
  )
  if ! printf '%s' "$up_pair" | grep -qE -- '--users-port|--exit' \
     && grep -qx 'port=8446' "$se_base/s1/install.conf" \
     && grep -qx 'users_port=8445' "$se_base/s1/install.conf" \
     && grep -qx 'users_addr=0.0.0.0' "$se_base/s1/install.conf"; then
    ok "update pairing_cmd omits service ports and sync_edited_ports keeps install.conf aligned"
  else
    bad "up_pair=[$up_pair] or sync_edited_ports failed"
  fi

  # 22. --min-rev guard, peer update hints, and SCRIPT_SHA update command
  mr_ok=0; bash ww-install.sh entry --carrier tcp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --reality off --encrypt off --min-rev 5 --dry-run </dev/null >/dev/null 2>&1 || mr_ok=$?
  mr_ok2=0; bash ww-install.sh entry --carrier tcp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --reality off --encrypt off --min-rev 4 --dry-run </dev/null >/dev/null 2>&1 || mr_ok2=$?
  mr_old=$(bash ww-install.sh --min-rev 999 --dry-run </dev/null 2>&1) && mr_old_rc=0 || mr_old_rc=$?
  mr_zero=0; bash ww-install.sh --min-rev 0 --dry-run </dev/null >/dev/null 2>&1 && mr_zero=1 || true
  mr_bad=0; bash ww-install.sh --min-rev abc --dry-run </dev/null >/dev/null 2>&1 && mr_bad=1 || true
  fake_sha="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  lp_hint=$(
    eval "$(sed -n '/^default_mtu() {/,/^}/p;/^peer_update_hint() {/,/^}/p;/^layer_pairing() {/,/^}/p' ww-install.sh)"
    # shellcheck disable=SC2329,SC2034
    say() { printf '%s\n' "$*"; }
    # shellcheck disable=SC2034
    role=entry SLUG=en reality=on encrypt=off pkt_encrypt=off MTU=1380 pass=abc123 sni=site-c.example.com \
    SCRIPT_REV=5 SCRIPT_SHA="$fake_sha" WW_MIRROR_BASE="http://192.0.2.169:8080/dl" C_CY="" C_RST=""
    layer_pairing
  )
  if [ "$mr_ok" = 0 ] && [ "$mr_ok2" = 0 ] && [ "$mr_old_rc" != 0 ] && printf '%s\n' "$mr_old" | grep -q 'too old' \
     && [ "$mr_zero" = 0 ] && [ "$mr_bad" = 0 ] \
     && printf '%s\n' "$en_off_out" | grep -q -- '--min-rev 5 --name en' \
     && printf '%s\n' "$up_pair" | grep -q -- '--min-rev 5 ' \
     && printf '%s\n' "$lp_hint" | grep -q -- '--min-rev 5 --name en' \
     && printf '%s\n' "$lp_hint" | grep -q "echo '$fake_sha  ww-install.sh' | sha256sum -c -"; then
    ok "--min-rev enforces script revision and peer update hints include hash-pinned update"
  else
    bad "--min-rev / peer hint failed: ok=$mr_ok ok2=$mr_ok2 old_rc=$mr_old_rc zero=$mr_zero bad=$mr_bad"
  fi

  # 23-26. Server IP updates (apply_ips, change_tunnel_ips, sync_edited_ips, --set-ip, ip_pairing)
  ip_base="$tmp/ipb"; mkdir -p "$ip_base/en_tcp" "$ip_base/ex_tcp" "$ip_base/ex_udp" "$ip_base/en_raw" "$ip_base/ex_raw_pe" "$ip_base/raw_sp" "$ip_base/ex_ping" "$ip_base/rb" "$ip_base/mn"
  # 23a. tcp entry with multi-port listeners + extra whitelist entry
  printf 'slug=en_tcp\nrole=entry\npeer=203.0.113.7\nport=2053\ncarrier=tcp\nlocal_ip=198.51.100.42\nusers_port=443\nusers_addr=0.0.0.0\nreality=on\nencrypt=off\n' > "$ip_base/en_tcp/install.conf"
  cat > "$ip_base/en_tcp/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "peers_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 2053, "nodelay": true, "whitelist": ["203.0.113.7/32", "10.0.0.1/32"] }, "next": "reverse_server" },
    { "name": "reverse_server", "type": "ReverseServer", "settings": {}, "next": "bridge_reverse_side" },
    { "name": "bridge_reverse_side", "type": "Bridge", "settings": { "pair": "bridge_user_side" } },
    { "name": "bridge_user_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_side" } },
    { "name": "users_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 443 }, "next": "bridge_user_side" },
    { "name": "users_inbound_2", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": [2000, 2010] }, "next": "bridge_user_side" }
] }
JSON
  # 23b. tcp exit with dynamic port 0
  printf 'slug=ex_tcp\nrole=exit\npeer=198.51.100.42\nport=2053\ncarrier=tcp\nlocal_ip=203.0.113.7\nexit_target=127.0.0.1:443\nreality=on\nencrypt=off\n' > "$ip_base/ex_tcp/install.conf"
  cat > "$ip_base/ex_tcp/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "outbound_to_local_service", "type": "TcpConnector", "settings": { "address": "127.0.0.1", "port": 0, "nodelay": true } },
    { "name": "bridge_local_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_client_side" }, "next": "outbound_to_local_service" },
    { "name": "bridge_reverse_client_side", "type": "Bridge", "settings": { "pair": "bridge_local_side" }, "next": "reverse_client" },
    { "name": "reverse_client", "type": "ReverseClient", "settings": {}, "next": "tcp_to_entry" },
    { "name": "tcp_to_entry", "type": "TcpConnector", "settings": { "address": "198.51.100.42", "port": 2053, "nodelay": true } }
] }
JSON
  # 23c. udp exit
  printf 'slug=ex_udp\nrole=exit\npeer=198.51.100.42\nport=2054\ncarrier=udp\nlocal_ip=203.0.113.7\nexit_target=127.0.0.1:443\nreality=off\nencrypt=on\n' > "$ip_base/ex_udp/install.conf"
  cat > "$ip_base/ex_udp/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "outbound_to_local_service", "type": "TcpConnector", "settings": { "address": "127.0.0.1", "port": 443 } },
    { "name": "bridge_local_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_client_side" }, "next": "outbound_to_local_service" },
    { "name": "bridge_reverse_client_side", "type": "Bridge", "settings": { "pair": "bridge_local_side" }, "next": "reverse_client" },
    { "name": "reverse_client", "type": "ReverseClient", "settings": {}, "next": "udp_client" },
    { "name": "udp_client", "type": "KcpClient", "settings": {}, "next": "udp_out" },
    { "name": "udp_out", "type": "UdpConnector", "settings": { "address": "198.51.100.42", "port": 2054 } }
] }
JSON
  # 24a. raw entry (wire-first)
  printf 'slug=en_raw\nrole=entry\npeer=203.0.113.7\nport=2055\ncarrier=raw\nproto=50\nnet=172.31.90\ntun=wwesp0\nlocal_ip=198.51.100.42\nreality=on\nencrypt=off\n' > "$ip_base/en_raw/install.conf"
  cat > "$ip_base/en_raw/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-in", "type": "RawSocket", "settings": { "capture-filter-mode": "source-ip", "capture-ip": "203.0.113.7" }, "next": "carrier-swap" },
    { "name": "carrier-swap", "type": "IpManipulator", "settings": { "protoswap-tcp": 50 }, "next": "carrier-addr" },
    { "name": "carrier-addr", "type": "IpOverrider", "settings": { "up": { "source-ip": { "ipv4": "172.31.90.2" }, "dest-ip": { "ipv4": "172.31.90.1" } }, "down": { "source-ip": { "ipv4": "198.51.100.42" }, "dest-ip": { "ipv4": "203.0.113.7" } } }, "next": "carrier-tun" },
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp0", "device-ip": "172.31.90.1/24", "device-mtu": 1380 } }
] }
JSON
  # 24b. raw exit with pkt_encrypt=on (tun-first)
  printf 'slug=ex_raw_pe\nrole=exit\npeer=198.51.100.42\nport=2056\ncarrier=raw\nproto=50\nnet=172.31.91\ntun=wwesp1\nlocal_ip=203.0.113.7\npkt_encrypt=on\nreality=off\nencrypt=off\n' > "$ip_base/ex_raw_pe/install.conf"
  cat > "$ip_base/ex_raw_pe/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp1", "device-ip": "172.31.91.2/24", "device-mtu": 1340 }, "next": "carrier-enc" },
    { "name": "carrier-enc", "type": "EncryptionClient", "settings": { "packet-mode": true }, "next": "carrier-addr" },
    { "name": "carrier-addr", "type": "IpOverrider", "settings": { "up": { "source-ip": { "ipv4": "203.0.113.7" }, "dest-ip": { "ipv4": "198.51.100.42" } }, "down": { "source-ip": { "ipv4": "172.31.91.1" }, "dest-ip": { "ipv4": "172.31.91.2" } } }, "next": "carrier-swap" },
    { "name": "carrier-swap", "type": "IpManipulator", "settings": { "protoswap-tcp": 50 }, "next": "carrier-in" },
    { "name": "carrier-in", "type": "RawSocket", "settings": { "capture-filter-mode": "source-ip", "capture-ip": "198.51.100.42" } }
] }
JSON
  # 24c. raw entry spoofed
  printf 'slug=raw_sp\nrole=entry\npeer=203.0.113.7\nport=2057\ncarrier=raw\nproto=50\nnet=172.31.92\ntun=wwesp2\nssrc=192.0.2.25\nsdst=192.0.2.50\nlocal_ip=198.51.100.42\nreality=on\nencrypt=off\n' > "$ip_base/raw_sp/install.conf"
  cat > "$ip_base/raw_sp/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-in", "type": "RawSocket", "settings": { "capture-filter-mode": "source-ip", "capture-ip": "192.0.2.50" }, "next": "carrier-swap" },
    { "name": "carrier-swap", "type": "IpManipulator", "settings": { "protoswap-tcp": 50 }, "next": "carrier-addr" },
    { "name": "carrier-addr", "type": "IpOverrider", "settings": { "up": { "source-ip": { "ipv4": "172.31.92.2" }, "dest-ip": { "ipv4": "172.31.92.1" } }, "down": { "source-ip": { "ipv4": "192.0.2.25" }, "dest-ip": { "ipv4": "203.0.113.7" } } }, "next": "carrier-tun" },
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp2", "device-ip": "172.31.92.1/24", "device-mtu": 1380 } }
] }
JSON
  # 24d. ping exit
  printf 'slug=ex_ping\nrole=exit\npeer=198.51.100.42\nport=2058\ncarrier=ping\nnet=172.32.42\ntun=wwesp3\nlocal_ip=203.0.113.7\nreality=off\nencrypt=on\n' > "$ip_base/ex_ping/install.conf"
  cat > "$ip_base/ex_ping/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp3", "device-ip": "172.32.42.2/24", "device-mtu": 1380 }, "next": "ping-client" },
    { "name": "ping-client", "type": "PingClient", "settings": { "local-ipv4": "203.0.113.7", "peer-ipv4": "198.51.100.42" }, "next": "carrier-out" },
    { "name": "carrier-out", "type": "RawSocket", "settings": { "capture-filter-mode": "source-ip", "capture-ips": ["198.51.100.42"] } }
] }
JSON

  # Dry-run CLI --set-ip check (touches nothing)
  ip_dry=$(WW_BASE="$ip_base" bash ww-install.sh --set-ip --name en_tcp --peer 203.0.113.99 --dry-run </dev/null 2>&1)
  ip_dry_unchanged=0
  grep -q '"203.0.113.7/32"' "$ip_base/en_tcp/nodes.json" && grep -qx 'peer=203.0.113.7' "$ip_base/en_tcp/install.conf" && ip_dry_unchanged=1
  run_ip_sub() {
    (
      eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_ipv6() {/,/^}/p;/^is_ip() /p;/^strip_ip_brackets() /p;/^expand_ipv6() {/,/^}/p;/^is_private6() {/,/^}/p;/^detect_local_ip6() {/,/^}/p;/^detect_peer_local_ip() {/,/^}/p;/^is_raw() /p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^default_mtu() {/,/^}/p;/^conf_set() /p;/^tunnels_list() {/,/^}/p;/^reset_state() {/,/^}/p;/^read_conf() {/,/^}/p;/^load_tunnel() {/,/^}/p;/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^read_nodes_ips() {/,/^}/p;/^sync_edited_ips() {/,/^}/p;/^peer_update_hint() {/,/^}/p;/^ip_pairing() {/,/^}/p;/^apply_ips() {/,/^}/p;/^change_tunnel_ips() {/,/^}/p' ww-install.sh)"
      # shellcheck disable=SC2329,SC2034
      die() { printf 'DIE %s\n' "$*"; exit 1; }
      # shellcheck disable=SC2329,SC2034
      say() { printf '%s\n' "$*"; }
      # shellcheck disable=SC2329,SC2034
      ping_net() { printf '172.32.99'; }
      # shellcheck disable=SC2329,SC2034
      unit_stable() { return 0; }
      # shellcheck disable=SC2329,SC2034
      systemctl() { return 1; }
      # shellcheck disable=SC2034
      BASE="$ip_base" SCRIPT_REV=5 SCRIPT_SHA="$fake_sha" WW_MIRROR_BASE="http://192.0.2.169:8080/dl" C_CY="" C_GR="" C_RST=""
      "$@"
    )
  }
  en_tcp_out=$(run_ip_sub apply_ips en_tcp 203.0.113.99 "")
  ex_tcp_out=$(run_ip_sub apply_ips ex_tcp 198.51.100.88 "")
  ex_udp_out=$(run_ip_sub apply_ips ex_udp 198.51.100.88 203.0.113.99)
  ip_23_ok=0
  "$PY" - "$ip_base" <<'CHK' && ip_23_ok=1
import json, sys
b = sys.argv[1]
en = {n["name"]: n for n in json.load(open(f"{b}/en_tcp/nodes.json"))["nodes"]}
assert en["peers_inbound"]["settings"]["whitelist"] == ["203.0.113.99/32", "10.0.0.1/32"]
assert en["users_inbound"]["settings"]["port"] == 443
assert en["users_inbound_2"]["settings"]["port"] == [2000, 2010]
ex = {n["name"]: n for n in json.load(open(f"{b}/ex_tcp/nodes.json"))["nodes"]}
assert ex["tcp_to_entry"]["settings"]["address"] == "198.51.100.88"
assert ex["outbound_to_local_service"]["settings"]["port"] == 0
ud = {n["name"]: n for n in json.load(open(f"{b}/ex_udp/nodes.json"))["nodes"]}
assert ud["udp_out"]["settings"]["address"] == "198.51.100.88"
CHK
  if [ "$ip_23_ok" = 1 ] \
     && [ "$ip_dry_unchanged" = 1 ] \
     && printf '%s\n' "$ip_dry" | grep -qE 'peer[[:space:]]*:[[:space:]]*203.0.113.7 -> 203.0.113.99' \
     && printf '%s\n' "$en_tcp_out" | grep -q -- '--min-rev 5 --set-ip --name en_tcp --local-ip 203.0.113.99' \
     && printf '%s\n' "$ex_tcp_out" | grep -q -- '--min-rev 5 --set-ip --name ex_tcp --local-ip 198.51.100.88' \
     && printf '%s\n' "$ex_udp_out" | grep -q -- '--min-rev 5 --set-ip --name ex_udp --peer 203.0.113.99 --local-ip 198.51.100.88' \
     && grep -qx 'peer=203.0.113.99' "$ip_base/en_tcp/install.conf" \
     && grep -qx 'local_ip=203.0.113.99' "$ip_base/ex_udp/install.conf"; then
    ok "--set-ip / apply_ips updates tcp & udp (both roles), preserves ports/whitelist, and swaps peer commands"
  else
    bad "--set-ip tcp/udp check failed: ok=$ip_23_ok"
  fi

  # 24. raw wire-first, raw pkt_encrypt tun-first, raw spoofed, and ping keep TUN net & spoof intact
  run_ip_sub apply_ips en_raw 203.0.113.99 198.51.100.88 >/dev/null
  run_ip_sub apply_ips ex_raw_pe 198.51.100.88 203.0.113.99 >/dev/null
  run_ip_sub apply_ips raw_sp 203.0.113.99 198.51.100.88 >/dev/null
  run_ip_sub apply_ips ex_ping 198.51.100.88 203.0.113.99 >/dev/null
  ip_24_ok=0
  "$PY" - "$ip_base" <<'CHK' && ip_24_ok=1
import json, sys
b = sys.argv[1]
r1 = {n["name"]: n for n in json.load(open(f"{b}/en_raw/nodes.json"))["nodes"]}
assert r1["carrier-in"]["settings"]["capture-ip"] == "203.0.113.99"
assert r1["carrier-addr"]["settings"]["down"] == {"source-ip": {"ipv4": "198.51.100.88"}, "dest-ip": {"ipv4": "203.0.113.99"}}
assert r1["carrier-addr"]["settings"]["up"] == {"source-ip": {"ipv4": "172.31.90.2"}, "dest-ip": {"ipv4": "172.31.90.1"}}
r2 = {n["name"]: n for n in json.load(open(f"{b}/ex_raw_pe/nodes.json"))["nodes"]}
assert r2["carrier-in"]["settings"]["capture-ip"] == "198.51.100.88"
assert r2["carrier-addr"]["settings"]["up"] == {"source-ip": {"ipv4": "203.0.113.99"}, "dest-ip": {"ipv4": "198.51.100.88"}}
assert r2["carrier-addr"]["settings"]["down"] == {"source-ip": {"ipv4": "172.31.91.1"}, "dest-ip": {"ipv4": "172.31.91.2"}}
sp = {n["name"]: n for n in json.load(open(f"{b}/raw_sp/nodes.json"))["nodes"]}
assert sp["carrier-in"]["settings"]["capture-ip"] == "192.0.2.50"
assert sp["carrier-addr"]["settings"]["down"] == {"source-ip": {"ipv4": "192.0.2.25"}, "dest-ip": {"ipv4": "203.0.113.99"}}
pg = {n["name"]: n for n in json.load(open(f"{b}/ex_ping/nodes.json"))["nodes"]}
assert pg["carrier-out"]["settings"]["capture-ips"] == ["198.51.100.88"]
assert pg["ping-client"]["settings"] == {"local-ipv4": "203.0.113.99", "peer-ipv4": "198.51.100.88"}
assert pg["carrier-tun"]["settings"]["device-ip"] == "172.32.42.2/24"
CHK
  if [ "$ip_24_ok" = 1 ]; then
    ok "apply_ips updates raw (normal, pkt_encrypt tun-first, spoofed) and ping while keeping TUN net & spoof IPs"
  else
    bad "apply_ips raw/ping test failed"
  fi

  # 25. rollback on failed restart, interactive change_tunnel_ips, and sync_edited_ips
  cp -f "$ip_base/ex_tcp/install.conf" "$ip_base/rb/install.conf"
  sed -i 's/^slug=.*/slug=rb/' "$ip_base/rb/install.conf"
  cp -f "$ip_base/ex_tcp/nodes.json" "$ip_base/rb/nodes.json"
  cp -f "$ip_base/rb/nodes.json" "$ip_base/rb/nodes.orig"
  cp -f "$ip_base/rb/install.conf" "$ip_base/rb/conf.orig"
  rb_out=$(
    eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_ipv6() {/,/^}/p;/^is_ip() /p;/^strip_ip_brackets() /p;/^is_raw() /p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^default_mtu() {/,/^}/p;/^conf_set() /p;/^tunnels_list() {/,/^}/p;/^reset_state() {/,/^}/p;/^read_conf() {/,/^}/p;/^load_tunnel() {/,/^}/p;/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^read_nodes_ips() {/,/^}/p;/^peer_update_hint() {/,/^}/p;/^ip_pairing() {/,/^}/p;/^apply_ips() {/,/^}/p' ww-install.sh)"
    # shellcheck disable=SC2329,SC2034
    die() { printf 'DIE %s\n' "$*"; exit 1; }
    # shellcheck disable=SC2329,SC2034
    say() { printf '%s\n' "$*"; }
    # shellcheck disable=SC2329,SC2034
    systemctl() { [ "${1:-}" = is-active ] && printf 'active\n'; return 0; }
    # shellcheck disable=SC2329,SC2034
    unit_stable() { return 1; }
    # shellcheck disable=SC2034
    BASE="$ip_base" SCRIPT_REV=3 SCRIPT_SHA="$fake_sha" WW_MIRROR_BASE="http://192.0.2.169:8080/dl" C_CY="" C_GR="" C_RST=""
    apply_ips rb 198.51.100.123 ""
  ) || true
  cp -f "$ip_base/en_raw/install.conf" "$ip_base/mn/install.conf"
  sed -i 's/^slug=.*/slug=mn/' "$ip_base/mn/install.conf"
  cp -f "$ip_base/en_raw/nodes.json" "$ip_base/mn/nodes.json"
  mn_out=$(
    eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_ipv6() {/,/^}/p;/^is_ip() /p;/^strip_ip_brackets() /p;/^expand_ipv6() {/,/^}/p;/^is_private6() {/,/^}/p;/^detect_local_ip6() {/,/^}/p;/^detect_peer_local_ip() {/,/^}/p;/^is_raw() /p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^default_mtu() {/,/^}/p;/^conf_set() /p;/^tunnels_list() {/,/^}/p;/^reset_state() {/,/^}/p;/^read_conf() {/,/^}/p;/^load_tunnel() {/,/^}/p;/^json_ok() {/,/^}/p;/^restart_restored() {/,/^}/p;/^read_nodes_ips() {/,/^}/p;/^peer_update_hint() {/,/^}/p;/^ip_pairing() {/,/^}/p;/^apply_ips() {/,/^}/p;/^change_tunnel_ips() {/,/^}/p' ww-install.sh)"
    # shellcheck disable=SC2329,SC2034
    die() { exit 1; }
    # shellcheck disable=SC2329,SC2034
    say() { printf '%s\n' "$*"; }
    # shellcheck disable=SC2329,SC2034
    detect_local_ip() { printf '198.51.100.99'; }
    # shellcheck disable=SC2329,SC2034
    ask() { case "$1" in *"New Exit IP"*) printf '203.0.113.222' ;; *) printf '%s' "$2" ;; esac; }
    # shellcheck disable=SC2329,SC2034
    systemctl() { return 1; }
    # shellcheck disable=SC2034
    BASE="$ip_base" SCRIPT_REV=3 SCRIPT_SHA="$fake_sha" WW_MIRROR_BASE="http://192.0.2.169:8080/dl" C_CY="" C_GR="" C_RST=""
    change_tunnel_ips mn
  )
  sed -i 's/"198.51.100.99"/"198.51.100.55"/g; s/"203.0.113.222"/"203.0.113.111"/g' "$ip_base/mn/nodes.json"
  (
    eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_ipv6() {/,/^}/p;/^is_ip() /p;/^conf_set() /p;/^read_nodes_ips() {/,/^}/p;/^sync_edited_ips() {/,/^}/p' ww-install.sh)"
    # shellcheck disable=SC2329,SC2034
    say() { :; }
    # shellcheck disable=SC2034
    DIR="$ip_base/mn" peer=203.0.113.222 local_ip=198.51.100.99 ssrc="" NI_PEER="" NI_LOCAL_IP=""
    sync_edited_ips "$ip_base/mn/nodes.json"
  )
  if printf '%s\n' "$rb_out" | grep -q 'DIE .*restored previous config' \
     && cmp -s "$ip_base/rb/nodes.json" "$ip_base/rb/nodes.orig" \
     && cmp -s "$ip_base/rb/install.conf" "$ip_base/rb/conf.orig" \
     && printf '%s\n' "$mn_out" | grep -q -- '--set-ip --name mn --peer 198.51.100.99 --local-ip 203.0.113.222' \
     && grep -qx 'peer=203.0.113.111' "$ip_base/mn/install.conf" \
     && grep -qx 'local_ip=198.51.100.55' "$ip_base/mn/install.conf"; then
    ok "apply_ips rolls back on failed restart; change_tunnel_ips and sync_edited_ips work"
  else
    bad "rollback / menu change_tunnel_ips / sync_edited_ips failed"
  fi

  # 26. --set-ip validation and idempotent no-op
  sip_noname=0; WW_BASE="$ip_base" bash ww-install.sh --set-ip --peer 1.2.3.4 --dry-run </dev/null >/dev/null 2>&1 || sip_noname=$?
  sip_noip=0; WW_BASE="$ip_base" bash ww-install.sh --set-ip --name en_tcp --dry-run </dev/null >/dev/null 2>&1 || sip_noip=$?
  sip_badip=0; WW_BASE="$ip_base" bash ww-install.sh --set-ip --name en_tcp --peer nope --dry-run </dev/null >/dev/null 2>&1 || sip_badip=$?
  sip_badsp=0; WW_BASE="$ip_base" bash ww-install.sh --set-ip --name en_tcp --spoof-src 1.2.3.4 --dry-run </dev/null >/dev/null 2>&1 || sip_badsp=$?
  sip_same=$(run_ip_sub apply_ips en_tcp 203.0.113.99 "")
  if [ "$sip_noname" != 0 ] && [ "$sip_noip" != 0 ] && [ "$sip_badip" != 0 ] && [ "$sip_badsp" != 0 ] \
     && printf '%s\n' "$sip_same" | grep -q 'already uses those IPs'; then
    ok "--set-ip validates arguments and treats identical IPs as a no-op"
  else
    bad "--set-ip validation/noop: noname=$sip_noname noip=$sip_noip badip=$sip_badip badsp=$sip_badsp"
  fi

  # 27. Edit -> 5 Carrier switcher (change_tunnel_carrier + carrier_pairing) across tcp/esp/gre/udp/ping
  car_base="$tmp/carb"; car_unit="$tmp/caru"
  mkdir -p "$car_base/en_c" "$car_base/ex_pe" "$car_base/ex_p" "$car_base/rb_tcp" "$car_base/rb_esp" "$car_unit/waterwall@ex_pe.service.d" "$car_unit/waterwall@rb_esp.service.d"
  printf 'slug=en_c\nrole=entry\npeer=192.0.2.223\nport=2053\ncarrier=tcp\npass=dummysecret12345\nlocal_ip=192.0.2.40\nusers_port=443\nusers_addr=0.0.0.0\ncover=192.0.2.134:443\nsni=site-b.example.com\nreality=on\nencrypt=off\nww_version=v1.5.42\n' > "$car_base/en_c/install.conf"
  cat > "$car_base/en_c/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "peers_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 2053, "nodelay": true, "whitelist": ["192.0.2.223/32"] }, "next": "reality-server" },
    { "name": "reality-server", "type": "RealityServer", "settings": { "destination": "dest-visitor", "password": "dummysecret12345" }, "next": "reverse_server" },
    { "name": "reverse_server", "type": "ReverseServer", "settings": {}, "next": "bridge_reverse_side" },
    { "name": "bridge_reverse_side", "type": "Bridge", "settings": { "pair": "bridge_user_side" } },
    { "name": "bridge_user_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_side" } },
    { "name": "users_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 443, "nodelay": true }, "next": "bridge_user_side" },
    { "name": "dest-visitor", "type": "TcpConnector", "settings": { "address": "192.0.2.134", "port": 443, "nodelay": true } }
] }
JSON
  printf '{}\n' > "$car_base/en_c/core.json"

  printf 'slug=ex_pe\nindex=1\ntun=wwesp1\nnet=10.10.21\nrole=exit\npeer=198.51.100.42\nport=2054\ncarrier=raw\nproto=50\npass=MySecretPass12\nlocal_ip=203.0.113.7\nexit_target=127.0.0.1:443\nreality=off\nencrypt=off\npkt_encrypt=on\nww_version=v1.5.42\n' > "$car_base/ex_pe/install.conf"
  cat > "$car_base/ex_pe/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp1", "device-ip": "10.10.21.2/24", "device-mtu": 1340 }, "next": "carrier-enc" },
    { "name": "carrier-enc", "type": "EncryptionClient", "settings": { "packet-mode": true }, "next": "carrier-addr" },
    { "name": "carrier-addr", "type": "IpOverrider", "settings": {}, "next": "carrier-swap" },
    { "name": "carrier-swap", "type": "IpManipulator", "settings": { "protoswap-tcp": 50 }, "next": "carrier-in" },
    { "name": "carrier-in", "type": "RawSocket", "settings": {} },
    { "name": "outbound_to_local_service", "type": "TcpConnector", "settings": { "address": "127.0.0.1", "port": 443 } },
    { "name": "bridge_local_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_client_side" }, "next": "outbound_to_local_service" },
    { "name": "bridge_reverse_client_side", "type": "Bridge", "settings": { "pair": "bridge_local_side" }, "next": "reverse_client" },
    { "name": "reverse_client", "type": "ReverseClient", "settings": {}, "next": "tcp_to_entry" },
    { "name": "tcp_to_entry", "type": "TcpConnector", "settings": { "address": "10.10.21.1", "port": 2054 } }
] }
JSON
  printf '{"misc":{"mtu":1500}}\n' > "$car_base/ex_pe/core.json"
  printf '[Service]\nExecStartPre=-/sbin/ip link delete wwesp1\n' > "$car_unit/waterwall@ex_pe.service.d/tun.conf"

  printf 'slug=ex_p\nrole=exit\npeer=198.51.100.42\nport=2058\ncarrier=tcp\npass=dummysecret12345\nlocal_ip=203.0.113.7\nexit_target=127.0.0.1:8445\nsni=site-b.example.com\nreality=on\nencrypt=off\nww_version=v1.5.42\n' > "$car_base/ex_p/install.conf"
  cat > "$car_base/ex_p/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "outbound_to_local_service", "type": "TcpConnector", "settings": { "address": "127.0.0.1", "port": 8445 } },
    { "name": "bridge_local_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_client_side" }, "next": "outbound_to_local_service" },
    { "name": "bridge_reverse_client_side", "type": "Bridge", "settings": { "pair": "bridge_local_side" }, "next": "reverse_client" },
    { "name": "reverse_client", "type": "ReverseClient", "settings": {}, "next": "reality-client" },
    { "name": "reality-client", "type": "RealityClient", "settings": { "sni": "site-b.example.com" }, "next": "tcp_to_entry" },
    { "name": "tcp_to_entry", "type": "TcpConnector", "settings": { "address": "198.51.100.42", "port": 2058 } }
] }
JSON
  printf '{}\n' > "$car_base/ex_p/core.json"

  cp "$car_base/en_c/install.conf" "$car_base/rb_tcp/install.conf"; sed -i 's/slug=en_c/slug=rb_tcp/' "$car_base/rb_tcp/install.conf"
  cp "$car_base/en_c/nodes.json" "$car_base/rb_tcp/nodes.json"
  cp "$car_base/en_c/core.json" "$car_base/rb_tcp/core.json"

  printf 'slug=rb_esp\nindex=2\ntun=wwesp2\nnet=10.10.22\nrole=entry\npeer=192.0.2.223\nport=2059\ncarrier=raw\nproto=50\npass=dummysecret12345\nlocal_ip=192.0.2.40\nusers_port=443\ncover=192.0.2.134:443\nsni=site-b.example.com\nreality=on\nencrypt=off\nww_version=v1.5.42\n' > "$car_base/rb_esp/install.conf"
  cat > "$car_base/rb_esp/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-in", "type": "RawSocket", "settings": { "capture-filter-mode": "source-ip", "capture-ip": "192.0.2.223" }, "next": "carrier-swap" },
    { "name": "carrier-swap", "type": "IpManipulator", "settings": { "protoswap-tcp": 50 }, "next": "carrier-addr" },
    { "name": "carrier-addr", "type": "IpOverrider", "settings": {}, "next": "carrier-tun" },
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp2", "device-ip": "10.10.22.1/24", "device-mtu": 1380 } },
    { "name": "peers_inbound", "type": "TcpListener", "settings": { "address": "10.10.22.1", "port": 2059 }, "next": "reality-server" },
    { "name": "reality-server", "type": "RealityServer", "settings": {}, "next": "reverse_server" },
    { "name": "reverse_server", "type": "ReverseServer", "settings": {}, "next": "bridge_reverse_side" },
    { "name": "bridge_reverse_side", "type": "Bridge", "settings": { "pair": "bridge_user_side" } },
    { "name": "bridge_user_side", "type": "Bridge", "settings": { "pair": "bridge_reverse_side" } },
    { "name": "users_inbound", "type": "TcpListener", "settings": { "address": "0.0.0.0", "port": 443 }, "next": "bridge_user_side" },
    { "name": "dest-visitor", "type": "TcpConnector", "settings": { "address": "192.0.2.134", "port": 443 } }
] }
JSON
  printf '{"misc":{"mtu":1500}}\n' > "$car_base/rb_esp/core.json"
  printf '[Service]\nExecStartPre=-/sbin/ip link delete wwesp2\n' > "$car_unit/waterwall@rb_esp.service.d/tun.conf"

  run_carrier_sub() {
    local active=${1:-0} stable_rc=${2:-0}; shift 2
    (
      WW_BASE="$car_base" WW_UNITDIR="$car_unit" eval "$(sed '$d' ww-install.sh)"
      # shellcheck disable=SC2329,SC2034
      die() { printf 'DIE %s\n' "$*"; exit 1; }
      # shellcheck disable=SC2329,SC2034
      say() { printf '%s\n' "$*"; }
      # shellcheck disable=SC2329,SC2034
      check_raw_prereqs() { return 0; }
      # shellcheck disable=SC2329,SC2034
      live_tun_conflict() { return 1; }
      # shellcheck disable=SC2329,SC2034
      find_free_tun_subnet() { printf '10.10.20'; }
      # shellcheck disable=SC2329,SC2034
      detect_local_ip() { printf '%s' "${MOCK_LOCAL_IP:-}"; }
      # shellcheck disable=SC2329,SC2034
      resolve_domain_ip() { printf '198.51.100.77'; }
      # shellcheck disable=SC2329,SC2034
      lookup_ipv4() { printf '198.51.100.77'; }
      # shellcheck disable=SC2329,SC2034
      cover_check() { COVER_WARN=0; return 0; }
      # shellcheck disable=SC2329,SC2034
      unit_stable() { return "$stable_rc"; }
      # shellcheck disable=SC2329,SC2034
      systemctl() {
        case "${1:-}" in
          is-active)
            if [ "$active" = 1 ]; then
              [ "${2:-}" = "--quiet" ] || printf 'active\n'
              return 0
            fi
            [ "${2:-}" = "--quiet" ] || printf 'inactive\n'
            return 3 ;;
          *) return 0 ;;
        esac
      }
      # shellcheck disable=SC2034
      BIN="$tmp/no-such-binary" SCRIPT_REV=5 SCRIPT_SHA="$fake_sha" WW_MIRROR_BASE="http://192.0.2.169:8080/dl" C_CY="" C_YE="" C_GR="" C_RST=""
      "$@"
    )
  }

  en_esp_out=$(printf '2\n1\nn\n' | run_carrier_sub 1 0 change_tunnel_carrier en_c 2>/dev/null)
  en_esp_ok=0
  "$PY" - "$car_base/en_c/nodes.json" <<'CHK' && en_esp_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["carrier-in"]["type"] == "RawSocket"
assert by["carrier-swap"]["settings"]["protoswap-tcp"] == 50
assert by["carrier-tun"]["settings"]["device-name"] == "wwesp0"
assert by["carrier-tun"]["settings"]["device-ip"] == "10.10.20.1/24"
assert by["peers_inbound"]["settings"]["port"] == 2053
assert by["users_inbound"]["settings"]["address"] == "0.0.0.0"
assert by["users_inbound"]["settings"]["port"] == 443
assert "reality-server" in by
CHK
  en_gre_out=$(printf '2\n2\ny\n192.0.2.25\n192.0.2.50\n' | run_carrier_sub 1 0 change_tunnel_carrier en_c 2>/dev/null)
  en_gre_ok=0
  "$PY" - "$car_base/en_c/nodes.json" <<'CHK' && en_gre_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["carrier-swap"]["settings"]["protoswap-tcp"] == 47
assert by["carrier-in"]["settings"]["capture-ip"] == "192.0.2.50"
assert by["carrier-addr"]["settings"]["down"]["source-ip"]["ipv4"] == "192.0.2.25"
assert by["carrier-tun"]["settings"]["device-ip"] == "10.10.20.1/24"
CHK
  ex_udp_out=$(printf '1\n2\n2\n' | run_carrier_sub 1 0 change_tunnel_carrier ex_pe 2>/dev/null)
  ex_udp_ok=0
  "$PY" - "$car_base/ex_pe/nodes.json" "$car_base/ex_pe/core.json" <<'CHK' && ex_udp_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["udp_out"]["type"] == "UdpConnector"
assert by["outbound_to_local_service"]["settings"]["port"] == 443
assert "enc-client" in by
assert "carrier-tun" not in by and "carrier-in" not in by
core = json.load(open(sys.argv[2]))
assert core["misc"]["mtu"] == 1380
CHK
  ex_ping_out=$(printf '2\n3\n' | run_carrier_sub 0 0 change_tunnel_carrier ex_p 2>/dev/null)
  ex_ping_ok=0
  "$PY" - "$car_base/ex_p/nodes.json" <<'CHK' && ex_ping_ok=1
import json, sys
by = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert by["ping-client"]["type"] == "PingClient"
assert by["carrier-out"]["type"] == "RawSocket"
assert by["carrier-tun"]["settings"]["device-ip"].startswith("172.32.")
assert by["tcp_to_entry"]["settings"]["port"] == 2058
assert by["outbound_to_local_service"]["settings"]["port"] == 8445
CHK
  if [ "$en_esp_ok" = 1 ] && [ "$en_gre_ok" = 1 ] && [ "$ex_udp_ok" = 1 ] && [ "$ex_ping_ok" = 1 ] \
     && grep -q 'ww-guard' "$car_unit/waterwall@en_c.service.d/tun.conf" \
     && grep -qx 'proto=47' "$car_base/en_c/install.conf" \
     && printf '%s\n' "$en_esp_out" | grep -q -- '--min-rev 5 --name en_c --carrier esp' \
     && ! printf '%s\n' "$en_esp_out" | grep -q -- '--users-port' \
     && printf '%s\n' "$en_gre_out" | grep -q -- '--min-rev 5 --name en_c --carrier gre --spoof-dst 192.0.2.25 --spoof-src 192.0.2.50' \
     && [ ! -e "$car_unit/waterwall@ex_pe.service.d/tun.conf" ] \
     && grep -qx 'carrier=udp' "$car_base/ex_pe/install.conf" \
     && grep -qx 'encrypt=on' "$car_base/ex_pe/install.conf" \
     && ! grep -q '^pkt_encrypt=on$' "$car_base/ex_pe/install.conf" \
     && printf '%s\n' "$ex_udp_out" | grep -q -- '--min-rev 5 --name ex_pe --carrier udp --reality off --encrypt on --pass MySecretPass12' \
     && ! printf '%s\n' "$ex_udp_out" | grep -q -- '--exit' \
     && [ -f "$car_unit/waterwall@ex_p.service.d/tun.conf" ] \
     && printf '%s\n' "$ex_ping_out" | grep -q -- '--min-rev 5 --name ex_p --carrier ping'; then
    ok "change_tunnel_carrier switches tcp/esp/gre/udp/ping, migrates pkt_encrypt, manages tun.conf, and emits peer commands"
  else
    bad "change_tunnel_carrier failed: esp=$en_esp_ok gre=$en_gre_ok udp=$ex_udp_ok ping=$ex_ping_ok"
  fi

  # 28. change_tunnel_carrier no-op and rollback (including tun.conf create/remove restoration)
  cp "$car_base/ex_pe/install.conf" "$tmp/ex_pe_conf.ref"
  cp "$car_base/ex_pe/nodes.json" "$tmp/ex_pe_nodes.ref"
  nop_out=$(printf '1\n2\n' | run_carrier_sub 0 0 change_tunnel_carrier ex_pe 2>/dev/null)
  nop_ok=0
  cmp -s "$tmp/ex_pe_conf.ref" "$car_base/ex_pe/install.conf" && cmp -s "$tmp/ex_pe_nodes.ref" "$car_base/ex_pe/nodes.json" && nop_ok=1

  cp "$car_base/rb_tcp/nodes.json" "$tmp/rb_tcp_n.ref"
  cp "$car_base/rb_tcp/core.json" "$tmp/rb_tcp_c.ref"
  cp "$car_base/rb_tcp/install.conf" "$tmp/rb_tcp_i.ref"
  rb1_rc=0
  printf '2\n1\nn\n' | run_carrier_sub 1 1 change_tunnel_carrier rb_tcp >/dev/null 2>&1 || rb1_rc=$?
  rb1_ok=0
  if [ "$rb1_rc" != 0 ] && [ ! -e "$car_unit/waterwall@rb_tcp.service.d/tun.conf" ] \
     && cmp -s "$tmp/rb_tcp_n.ref" "$car_base/rb_tcp/nodes.json" \
     && cmp -s "$tmp/rb_tcp_c.ref" "$car_base/rb_tcp/core.json" \
     && cmp -s "$tmp/rb_tcp_i.ref" "$car_base/rb_tcp/install.conf"; then
    rb1_ok=1
  fi

  cp "$car_base/rb_esp/nodes.json" "$tmp/rb_esp_n.ref"
  cp "$car_base/rb_esp/core.json" "$tmp/rb_esp_c.ref"
  cp "$car_base/rb_esp/install.conf" "$tmp/rb_esp_i.ref"
  cp "$car_unit/waterwall@rb_esp.service.d/tun.conf" "$tmp/rb_esp_t.ref"
  rb2_rc=0
  printf '1\n1\n' | run_carrier_sub 1 1 change_tunnel_carrier rb_esp >/dev/null 2>&1 || rb2_rc=$?
  rb2_ok=0
  if [ "$rb2_rc" != 0 ] \
     && cmp -s "$tmp/rb_esp_t.ref" "$car_unit/waterwall@rb_esp.service.d/tun.conf" \
     && cmp -s "$tmp/rb_esp_n.ref" "$car_base/rb_esp/nodes.json" \
     && cmp -s "$tmp/rb_esp_c.ref" "$car_base/rb_esp/core.json" \
     && cmp -s "$tmp/rb_esp_i.ref" "$car_base/rb_esp/install.conf"; then
    rb2_ok=1
  fi
  if [ "$nop_ok" = 1 ] && [ "$rb1_ok" = 1 ] && [ "$rb2_ok" = 1 ] \
     && printf '%s\n' "$nop_out" | grep -q 'carrier unchanged (udp)'; then
    ok "change_tunnel_carrier treats identical carrier as no-op and rolls back configs + tun.conf on failed restart"
  else
    bad "change_tunnel_carrier noop/rollback failed: nop=$nop_ok rb1=$rb1_ok(rc=$rb1_rc) rb2=$rb2_ok(rc=$rb2_rc)"
  fi

  # 29. WaterWall v1.6.0 schema, new carriers, ping_v16_upgrade, apply_ips/mtu, tun.conf mtime, and adopt
  p6_pe_out=$(bash ww-install.sh entry --carrier ping6-6in4 --peer 203.0.113.9 --port 4053 \
                --pass abc123 --name zz --dry-run --local-ip 198.51.100.7 --reality off --encrypt off --pkt-encrypt on </dev/null 2>&1)
  p6_pe_json=$(printf '%s\n' "$p6_pe_out" | awk '/nodes.json ---/{f=1;next} /^----- /{f=0} f')
  legacy_ping=$(bash ww-install.sh entry --carrier ping --peer 203.0.113.9 --port 4053 \
                  --pass abc123 --name zz --bin "$tmp/fake154" --dry-run --local-ip 198.51.100.7 --reality off --encrypt off </dev/null 2>&1)
  legacy_ping_json=$(printf '%s\n' "$legacy_ping" | awk '/nodes.json ---/{f=1;next} /^----- /{f=0} f')
  gate_rc=0; bash ww-install.sh entry --carrier ping6 --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --bin "$tmp/fake154" --dry-run --local-ip 198.51.100.7 --reality off --encrypt off </dev/null >/dev/null 2>&1 || gate_rc=$?
  schema_ok=0
  "$PY" - "$tmp" "$p6_pe_json" "$legacy_ping_json" <<'CHK' && schema_ok=1
import json, os, sys

d, p6_pe_raw, leg_raw = sys.argv[1], sys.argv[2], sys.argv[3]
def load(name):
    return json.load(open(os.path.join(d, name)))

def by_name(doc):
    return {n["name"]: n for n in doc["nodes"]}

# v1.6.0 ping schema (both roles): IpOverrider present, opaque-flow-mode peer, no bypass-conntrack/inline IPs
en_p = by_name(load("entry-ping.json"))
assert en_p["carrier-in"]["next"] == "carrier-addr"
assert en_p["carrier-in"]["settings"].get("opaque-flow-mode") == "peer"
assert "bypass-conntrack" not in en_p["carrier-in"]["settings"]
assert en_p["carrier-addr"]["type"] == "IpOverrider"
assert en_p["carrier-addr"]["settings"]["down"]["source-ip"]["ipv4"] == "198.51.100.7"
assert en_p["carrier-addr"]["settings"]["down"]["dest-ip"]["ipv4"] == "203.0.113.9"
assert en_p["carrier-addr"]["next"] == "ping-server"
ps = en_p["ping-server"]["settings"]
assert not any(k in ps for k in ("local-ipv4", "peer-ipv4", "ttl", "tos"))

ex_p = by_name(load("exit-ping.json"))
assert ex_p["ping-client"]["next"] == "carrier-addr"
assert ex_p["carrier-addr"]["type"] == "IpOverrider"
assert ex_p["carrier-addr"]["settings"]["up"]["source-ip"]["ipv4"] == "198.51.100.7"
assert ex_p["carrier-addr"]["settings"]["up"]["dest-ip"]["ipv4"] == "203.0.113.9"
assert ex_p["carrier-addr"]["next"] == "carrier-out"
assert ex_p["carrier-out"]["settings"].get("opaque-flow-mode") == "peer"
assert "bypass-conntrack" not in ex_p["carrier-out"]["settings"]
pc = ex_p["ping-client"]["settings"]
assert not any(k in pc for k in ("local-ipv4", "peer-ipv4", "ttl", "tos"))

# pre-1.6 ping retains inline fields + bypass-conntrack without IpOverrider
leg = by_name(json.loads(leg_raw))
assert "carrier-addr" not in leg
assert leg["carrier-in"]["settings"].get("bypass-conntrack") is True
assert leg["ping-server"]["settings"]["local-ipv4"] == "198.51.100.7"

# Ping6 direct (proto 58, mtu 1380) & Ping6 6in4 (proto 41, mtu 1340 / 1300 with pkt-encrypt)
p6 = by_name(load("entry-ping6.json"))
assert p6["ping-server"]["type"] == "Ping6Server"
assert p6["ping-server"]["settings"]["mode"] == "direct"
assert p6["carrier-in"]["settings"]["capture-protocols"] == [58]
assert p6["carrier-tun"]["settings"]["device-mtu"] == 1380

p64_en = by_name(load("entry-ping6-6in4.json"))
assert p64_en["ping-server"]["settings"]["mode"] == "ipv6-in-ipv4"
assert p64_en["ping-server"]["settings"]["local-ipv6"] == "fd00:16::1"
assert p64_en["carrier-in"]["settings"]["capture-protocols"] == [41]
assert p64_en["carrier-tun"]["settings"]["device-mtu"] == 1340

p64_ex = by_name(load("exit-ping6-6in4.json"))
assert p64_ex["ping-client"]["settings"]["local-ipv6"] == "fd00:16::2"
assert p64_ex["carrier-tun"]["settings"]["device-mtu"] == 1340

p64_pe = by_name(json.loads(p6_pe_raw))
assert p64_pe["carrier-enc"]["type"] == "EncryptionServer"
assert p64_pe["carrier-tun"]["settings"]["device-mtu"] == 1300

# ENet, GNS, RTMP nodes + MTUs
en_en = by_name(load("entry-enet.json"))
assert en_en["enet_server"]["type"] == "EnetServer" and load("entry-enet.core.json")["misc"]["mtu"] == 1380
gn_en = by_name(load("entry-gns.json"))
assert gn_en["gns_server"]["type"] == "GnsServer" and gn_en["gns_server"]["settings"]["send-mtu"] == 1380
assert load("entry-gns.core.json")["misc"]["mtu"] == 1380
rt_ex = by_name(load("exit-rtmp.json"))
assert rt_ex["rtmp_client"]["type"] == "RtmpClient"
assert rt_ex["rtmp_client"]["settings"]["tc-url"] == "rtmp://203.0.113.9:4053/waterwall"
CHK

  # ping_v16_upgrade migration, opaque=off preservation, and idempotency
  p16_dir="$tmp/p16"
  mkdir -p "$p16_dir"
  cat > "$p16_dir/en.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-in", "type": "RawSocket", "settings": { "capture-filter-mode": "source-ip", "capture-ips": ["203.0.113.9"], "capture-protocols": [1], "bypass-conntrack": true, "multi-queue": true, "opaque-flow-mode": "auto" }, "next": "ping-server" },
    { "name": "ping-server", "type": "PingServer", "settings": { "local-ipv4": "198.51.100.7", "peer-ipv4": "203.0.113.9", "identifier": "random", "sequence-start": 1, "ttl": 64, "tos": 0 }, "next": "carrier-tun" },
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp0", "device-ip": "172.32.42.1/24", "device-mtu": 1380 } }
] }
JSON
  printf 'opaque=auto\n' > "$p16_dir/en.conf"
  cat > "$p16_dir/ex.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp1", "device-ip": "172.32.43.2/24", "device-mtu": 1340 }, "next": "ping-client" },
    { "name": "ping-client", "type": "PingClient", "settings": { "local-ipv4": "203.0.113.7", "peer-ipv4": "198.51.100.42", "ttl": 64, "tos": 0 }, "next": "carrier-out" },
    { "name": "carrier-out", "type": "RawSocket", "settings": { "capture-protocols": [1], "bypass-conntrack": true, "multi-queue": false } }
] }
JSON
  printf 'opaque=off\n' > "$p16_dir/ex.conf"
  p16_ok=0
  (
    eval "$(sed -n '/^ping_v16_upgrade() {/,/^}/p' ww-install.sh)"
    ping_v16_upgrade "$p16_dir/en.json" "$p16_dir/en.conf" && ! ping_v16_upgrade "$p16_dir/en.json" "$p16_dir/en.conf" \
      && ping_v16_upgrade "$p16_dir/ex.json" "$p16_dir/ex.conf" && ! ping_v16_upgrade "$p16_dir/ex.json" "$p16_dir/ex.conf"
  ) && "$PY" - "$p16_dir/en.json" "$p16_dir/ex.json" <<'CHK' && p16_ok=1
import json, sys
en = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert en["carrier-in"]["next"] == "carrier-addr"
assert "bypass-conntrack" not in en["carrier-in"]["settings"]
assert en["carrier-in"]["settings"].get("opaque-flow-mode") == "peer"
assert en["carrier-addr"]["type"] == "IpOverrider" and en["carrier-addr"]["next"] == "ping-server"
assert en["carrier-addr"]["settings"]["up"]["dest-ip"]["ipv4"] == "172.32.42.1"
assert en["carrier-addr"]["settings"]["down"]["dest-ip"]["ipv4"] == "203.0.113.9"
assert not any(k in en["ping-server"]["settings"] for k in ("local-ipv4", "peer-ipv4", "ttl", "tos"))
ex = {n["name"]: n for n in json.load(open(sys.argv[2]))["nodes"]}
assert ex["ping-client"]["next"] == "carrier-addr" and ex["carrier-addr"]["next"] == "carrier-out"
assert "bypass-conntrack" not in ex["carrier-out"]["settings"]
assert "opaque-flow-mode" not in ex["carrier-out"]["settings"]
CHK

  # ping_v16_upgrade leaves unmigratable pre-1.6 Ping* (missing RawSocket or TunDevice) and clean Ping6* untouched
  cat > "$p16_dir/no_raw.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-in", "type": "RawSocket", "settings": { "capture-protocols": [1], "bypass-conntrack": true }, "next": "custom-filter" },
    { "name": "custom-filter", "type": "IpManipulator", "settings": {}, "next": "ping-server" },
    { "name": "ping-server", "type": "PingServer", "settings": { "local-ipv4": "198.51.100.7", "peer-ipv4": "203.0.113.9", "ttl": 64, "tos": 0 }, "next": "carrier-tun" },
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp0", "device-ip": "172.32.42.1/24", "device-mtu": 1380 } }
] }
JSON
  cp "$p16_dir/no_raw.json" "$p16_dir/no_raw.orig"
  cp "$tmp/entry-ping6-6in4.json" "$p16_dir/p6.json"
  cp "$p16_dir/p6.json" "$p16_dir/p6.orig"
  p16_guard_ok=0
  (
    eval "$(sed -n '/^ping_v16_upgrade() {/,/^}/p' ww-install.sh)"
    ! ping_v16_upgrade "$p16_dir/no_raw.json" "" && ! ping_v16_upgrade "$p16_dir/p6.json" ""
  ) && cmp -s "$p16_dir/no_raw.json" "$p16_dir/no_raw.orig" && cmp -s "$p16_dir/p6.json" "$p16_dir/p6.orig" && p16_guard_ok=1
  [ "$p16_guard_ok" = 1 ] || p16_ok=0

  # apply_ips on rtmp & ping6-6in4 + apply_mtu on gns + change_tunnel_carrier mtime & new carriers + adopt_analyze_py
  mkdir -p "$car_base/rtmp_k" "$car_base/p64_i" "$car_base/gns_t"
  printf 'slug=rtmp_k\nrole=exit\npeer=203.0.113.9\nport=4053\ncarrier=rtmp\npass=abc123\nlocal_ip=203.0.113.7\nexit_target=127.0.0.1:443\nreality=off\nencrypt=off\nww_version=v1.6.0\n' > "$car_base/rtmp_k/install.conf"
  cp "$tmp/exit-rtmp.json" "$car_base/rtmp_k/nodes.json"
  cp "$tmp/exit-rtmp.core.json" "$car_base/rtmp_k/core.json"

  printf 'slug=p64_i\nindex=5\ntun=wwesp5\nnet=172.32.88\nrole=entry\npeer=203.0.113.9\nport=4053\ncarrier=ping6-6in4\npass=abc123\nlocal_ip=198.51.100.7\nusers_port=21112\nreality=off\nencrypt=off\nww_version=v1.6.0\n' > "$car_base/p64_i/install.conf"
  cp "$tmp/entry-ping6-6in4.json" "$car_base/p64_i/nodes.json"
  cp "$tmp/entry-ping6-6in4.core.json" "$car_base/p64_i/core.json"

  printf 'slug=gns_t\nrole=entry\npeer=203.0.113.9\nport=4053\ncarrier=gns\npass=abc123\nlocal_ip=198.51.100.7\nusers_port=21112\nreality=off\nencrypt=off\nww_version=v1.6.0\n' > "$car_base/gns_t/install.conf"
  cp "$tmp/entry-gns.json" "$car_base/gns_t/nodes.json"
  cp "$tmp/entry-gns.core.json" "$car_base/gns_t/core.json"

  run_carrier_sub 0 0 apply_ips rtmp_k 198.51.100.9 203.0.113.99 >/dev/null 2>&1
  run_carrier_sub 0 0 apply_ips p64_i 198.51.100.9 203.0.113.99 >/dev/null 2>&1
  run_carrier_sub 0 0 apply_mtu gns_t 1300 >/dev/null 2>&1

  "$PY" -c "import os,sys; os.utime(sys.argv[1], (1577836800, 1577836800))" "$car_unit/waterwall@en_c.service.d/tun.conf"
  printf '2\n1\nn\n' | run_carrier_sub 1 0 change_tunnel_carrier en_c >/dev/null 2>&1
  mtime_after=$("$PY" -c "import os,sys; print(int(os.stat(sys.argv[1]).st_mtime))" "$car_unit/waterwall@en_c.service.d/tun.conf")

  mkdir -p "$car_base/sw_i"
  cp "$car_base/en_c/install.conf" "$car_base/sw_i/install.conf"
  sed -i -e 's/slug=en_c/slug=sw_i/' -e 's/port=2053/port=2065/' -e 's/^carrier=.*/carrier=tcp/' -e '/^proto=/d' -e '/^tun=/d' -e '/^net=/d' -e '/^index=/d' "$car_base/sw_i/install.conf"
  cp "$tmp/entry-tcp.json" "$car_base/sw_i/nodes.json"
  sed -i 's/"port": 4053/"port": 2065/' "$car_base/sw_i/nodes.json"
  cp "$tmp/entry-tcp.core.json" "$car_base/sw_i/core.json"

  printf '1\n3\n' | run_carrier_sub 0 0 change_tunnel_carrier sw_i >/dev/null 2>&1
  en_sw_ok=0
  "$PY" - "$car_base/sw_i/nodes.json" "$car_base/rtmp_k/nodes.json" "$car_base/p64_i/nodes.json" "$car_base/gns_t/core.json" "$car_base/gns_t/nodes.json" <<'CHK' && en_sw_ok=1
import json, sys
def by(p): return {n["name"]: n for n in json.load(open(p))["nodes"]}
en_en = by(sys.argv[1])
assert en_en["enet_server"]["type"] == "EnetServer"
rt = by(sys.argv[2])
assert rt["tcp_to_entry"]["settings"]["address"] == "198.51.100.9"
assert rt["rtmp_client"]["settings"]["tc-url"] == "rtmp://198.51.100.9:4053/waterwall"
p64 = by(sys.argv[3])
assert p64["carrier-addr"]["settings"]["down"]["source-ip"]["ipv4"] == "203.0.113.99"
assert p64["carrier-addr"]["settings"]["down"]["dest-ip"]["ipv4"] == "198.51.100.9"
assert p64["carrier-in"]["settings"]["capture-ips"] == ["198.51.100.9"]
assert "peer-ipv4" not in p64["ping-server"]["settings"]
assert json.load(open(sys.argv[4]))["misc"]["mtu"] == 1300
assert by(sys.argv[5])["gns_server"]["settings"]["send-mtu"] == 1300
CHK

  printf '2\n5\n' | run_carrier_sub 0 0 change_tunnel_carrier sw_i >/dev/null 2>&1
  p64_sw_ok=0
  "$PY" - "$car_base/sw_i/nodes.json" <<'CHK' && p64_sw_ok=1
import json, sys
en_64 = {n["name"]: n for n in json.load(open(sys.argv[1]))["nodes"]}
assert en_64["ping-server"]["type"] == "Ping6Server"
assert en_64["ping-server"]["settings"]["mode"] == "ipv6-in-ipv4"
assert en_64["ping-server"]["settings"]["local-ipv6"] == "fd00:16::1"
assert en_64["carrier-in"]["settings"]["capture-protocols"] == [41]
assert en_64["carrier-tun"]["settings"]["device-mtu"] == 1340
CHK

  mkdir -p "$tmp/ad64" "$tmp/adrt"
  ad_ok=0
  (
    eval "$(sed -n '/^adopt_analyze_py() {/,/^}/p' ww-install.sh)"
    adopt_analyze_py "$tmp/entry-ping6-6in4.json" "$tmp/ad64"
    adopt_analyze_py "$tmp/exit-rtmp.json" "$tmp/adrt"
  ) && {
    v_kind=""; v_peer=""; v_lip=""; v_opaque=""; v_mtu=""; v_handbuilt=""; v_port=""
    # shellcheck source=/dev/null
    . "$tmp/ad64/chain-1.env"
    [ "$v_kind" = ping6-6in4 ] && [ "$v_peer" = 203.0.113.9 ] && [ "$v_lip" = 198.51.100.7 ] && [ "$v_opaque" = peer ] && [ "$v_mtu" = 1340 ] && [ "$v_handbuilt" = 0 ] || ad_ok=9
    # shellcheck source=/dev/null
    . "$tmp/adrt/chain-1.env"
    [ "$ad_ok" = 0 ] && [ "$v_kind" = rtmp ] && [ "$v_peer" = 203.0.113.9 ] && [ "$v_port" = 4053 ] && [ "$v_handbuilt" = 0 ] && ad_ok=1
  }

  if [ "$gate_rc" != 0 ] && [ "$schema_ok" = 1 ] && [ "$p16_ok" = 1 ] \
     && [ "$mtime_after" = 1577836800 ] && [ "$en_sw_ok" = 1 ] && [ "$p64_sw_ok" = 1 ] && [ "$ad_ok" = 1 ]; then
    ok "v1.6.0 Ping/IpOverrider, 5 new carriers, ping_v16_upgrade, apply_ips/mtu, unchanged tun.conf mtime, and adopt pass"
  else
    bad "v1.6.0 check failed: gate=$gate_rc schema=$schema_ok p16=$p16_ok mtime=$mtime_after en=$en_sw_ok p64=$p64_sw_ok ad=$ad_ok"
  fi

  # 30. IPv6 peer support for L4 carriers (helpers, dry-run, validations, apply_ips, carrier gate, count_links, adopt)
  v6_helper_ok=0
  (
    eval "$(sed -n '/^is_ipv4() {/,/^}/p;/^is_ipv6() {/,/^}/p;/^is_ip() /p;/^strip_ip_brackets() /p;/^ip_cidr() /p;/^listen_bind() /p;/^url_host() /p;/^peer_slug_suffix() {/,/^}/p;/^expand_ipv6() {/,/^}/p;/^is_private6() {/,/^}/p' ww-install.sh)"
    is_ipv6 "2a01:f900:12:176::1" && is_ipv6 "2001:db8::" && is_ipv6 "::1" \
      && is_ipv6 "2a10:ed40:9:b:dfd5:361:d391:368e" && is_ipv6 "1:2:3:4:5:6:7:8" \
      && ! is_ipv6 "" && ! is_ipv6 ":" && ! is_ipv6 ":1" && ! is_ipv6 "1:" \
      && ! is_ipv6 "2001:db8:::1" && ! is_ipv6 "2001:db8::1::2" \
      && ! is_ipv6 "1:2:3:4:5:6:7" && ! is_ipv6 "1:2:3:4:5:6:7::8" \
      && ! is_ipv6 "2001:db8::zzzz" && ! is_ipv6 "12345::1" \
      && is_ip "2a01:f900:12:176::1" && is_ip "203.0.113.9" \
      && [ "$(strip_ip_brackets '[2a01:f900:12:176::1]')" = "2a01:f900:12:176::1" ] \
      && [ "$(ip_cidr '2a01:f900:12:176::1')" = "2a01:f900:12:176::1/128" ] \
      && [ "$(listen_bind '2a01:f900:12:176::1')" = "::" ] \
      && [ "$(url_host '2a01:f900:12:176::1')" = "[2a01:f900:12:176::1]" ] \
      && [ "$(expand_ipv6 '2a01:f900:12:176::1')" = "2a01:f900:0012:0176:0000:0000:0000:0001" ] \
      && [ "$(peer_slug_suffix '2a01:f900:12:176::1')" = "1" ] \
      && [ "$(peer_slug_suffix '2001:DB8::')" = "db8" ] \
      && is_private6 "::1" && is_private6 "fe80::1" && is_private6 "fd00::1" \
      && ! is_private6 "2a01:f900:12:176::1" && ! is_private6 "0fcd::1"
  ) && v6_helper_ok=1

  v6_en="2a10:ed40:9:b:dfd5:361:d391:368e"
  v6_tr="2a01:f900:12:176::1"
  v6_mat_ok=1
  for c in tcp udp enet gns rtmp; do
    out_i=$(bash ww-install.sh entry --carrier "$c" --peer "[$v6_tr]" --local-ip "$v6_en" --port 4053 --pass abc123 --name zzv6 --reality off --encrypt off --dry-run </dev/null 2>&1) || { v6_mat_ok=0; break; }
    out_k=$(bash ww-install.sh exit --carrier "$c" --peer "$v6_en" --local-ip "[$v6_tr]" --port 4053 --pass abc123 --name zzv6 --reality off --encrypt off --dry-run </dev/null 2>&1) || { v6_mat_ok=0; break; }
    printf '%s\n' "$out_i" | awk '/nodes.json ---/{f=1;next} /^----- /{f=0} f' > "$tmp/v6-ir-$c.json"
    printf '%s\n' "$out_k" | awk '/nodes.json ---/{f=1;next} /^----- /{f=0} f' > "$tmp/v6-kh-$c.json"
    "$PY" - "$c" "$tmp/v6-ir-$c.json" "$tmp/v6-kh-$c.json" "$v6_tr" "$v6_en" <<'CHK' || { v6_mat_ok=0; break; }
import json, sys
c, en_f, ex_f, tr6, en6 = sys.argv[1:6]
en = {n["name"]: n for n in json.load(open(en_f))["nodes"]}
ex = {n["name"]: n for n in json.load(open(ex_f))["nodes"]}
assert en["peers_inbound"]["settings"]["address"] == "::"
assert en["peers_inbound"]["settings"]["whitelist"] == [f"{tr6}/128"]
if c in ("udp", "enet", "gns"):
    assert ex["udp_out"]["settings"]["address"] == en6
else:
    assert ex["tcp_to_entry"]["settings"]["address"] == en6
if c == "rtmp":
    assert ex["rtmp_client"]["settings"]["tc-url"] == f"rtmp://[{en6}]:4053/waterwall"
CHK
  done

  # Reject IPv6 peer on raw/ping/ping6 and mismatched IP families
  v6_rej_ok=0
  r_esp=0; bash ww-install.sh entry --carrier esp --peer "$v6_tr" --local-ip 198.51.100.7 --port 4053 --pass abc123 --name zzv6 --dry-run </dev/null >/dev/null 2>&1 || r_esp=$?
  r_png=0; bash ww-install.sh entry --carrier ping --peer "$v6_tr" --local-ip 198.51.100.7 --port 4053 --pass abc123 --name zzv6 --dry-run </dev/null >/dev/null 2>&1 || r_png=$?
  r_p6=0; bash ww-install.sh entry --carrier ping6 --peer "$v6_tr" --local-ip 198.51.100.7 --port 4053 --pass abc123 --name zzv6 --dry-run </dev/null >/dev/null 2>&1 || r_p6=$?
  r_mix=0; bash ww-install.sh entry --carrier tcp --peer "$v6_tr" --local-ip 198.51.100.7 --port 4053 --pass abc123 --name zzv6 --dry-run </dev/null >/dev/null 2>&1 || r_mix=$?
  [ "$r_esp" != 0 ] && [ "$r_png" != 0 ] && [ "$r_p6" != 0 ] && [ "$r_mix" != 0 ] && v6_rej_ok=1

  # apply_ips on IPv6 + IPv4->IPv6 migration + carrier switch block to raw
  mkdir -p "$car_base/v6_en" "$car_base/v6_rt" "$car_base/mig_en"
  printf 'slug=v6_en\nrole=entry\npeer=%s\nport=4090\ncarrier=tcp\npass=abc123\nlocal_ip=%s\nusers_port=21990\nreality=off\nencrypt=off\nww_version=v1.6.0\n' "$v6_tr" "$v6_en" > "$car_base/v6_en/install.conf"
  cp "$tmp/v6-ir-tcp.json" "$car_base/v6_en/nodes.json"
  printf 'slug=v6_rt\nrole=exit\npeer=%s\nport=4053\ncarrier=rtmp\npass=abc123\nlocal_ip=%s\nexit_target=127.0.0.1:443\nreality=off\nencrypt=off\nww_version=v1.6.0\n' "$v6_en" "$v6_tr" > "$car_base/v6_rt/install.conf"
  cp "$tmp/v6-kh-rtmp.json" "$car_base/v6_rt/nodes.json"
  printf 'slug=mig_en\nrole=entry\npeer=203.0.113.9\nport=4091\ncarrier=tcp\npass=abc123\nlocal_ip=198.51.100.7\nusers_port=21991\nreality=off\nencrypt=off\nww_version=v1.6.0\n' > "$car_base/mig_en/install.conf"
  cp "$tmp/entry-tcp.json" "$car_base/mig_en/nodes.json"

  run_carrier_sub 0 0 apply_ips v6_en "[2a01:f900:12:176::2]" "2a10:ed40:9:b::2" >/dev/null 2>&1
  run_carrier_sub 0 0 apply_ips v6_rt "2a10:ed40:9:b::2" "2a01:f900:12:176::2" >/dev/null 2>&1
  run_carrier_sub 0 0 apply_ips mig_en "2a01:f900:12:176::9" "2a10:ed40:9:b::9" >/dev/null 2>&1
  v6_mix_rc=0; run_carrier_sub 0 0 apply_ips mig_en "198.51.100.5" "" >/dev/null 2>&1 || v6_mix_rc=$?
  v6_car_rc=0; v6_car_out=$(printf '2\n1\n' | run_carrier_sub 0 0 change_tunnel_carrier v6_en 2>&1) || v6_car_rc=$?
  v6_ips_ok=0
  "$PY" - "$car_base/v6_en/nodes.json" "$car_base/v6_rt/nodes.json" "$car_base/mig_en/nodes.json" <<'CHK' && v6_ips_ok=1
import json, sys
def by(p): return {n["name"]: n for n in json.load(open(p))["nodes"]}
vi = by(sys.argv[1])
assert vi["peers_inbound"]["settings"]["address"] == "::"
assert vi["peers_inbound"]["settings"]["whitelist"] == ["2a01:f900:12:176::2/128"]
vr = by(sys.argv[2])
assert vr["tcp_to_entry"]["settings"]["address"] == "2a10:ed40:9:b::2"
assert vr["rtmp_client"]["settings"]["tc-url"] == "rtmp://[2a10:ed40:9:b::2]:4053/waterwall"
mg = by(sys.argv[3])
assert mg["peers_inbound"]["settings"]["address"] == "::"
assert mg["peers_inbound"]["settings"]["whitelist"] == ["2a01:f900:12:176::9/128"]
CHK

  # count_links bracketed IPv6 ss output + adopt_analyze_py on IPv6 L4 nodes.json
  v6_cl=$(
    eval "$(sed -n '/^is_ipv6() {/,/^}/p;/^expand_ipv6() {/,/^}/p;/^is_udp_kind() /p;/^count_links() {/,/^}/p' ww-install.sh)"
    # shellcheck disable=SC2329
    ss() { printf 'ESTAB 0 0 [2a10:ed40:9:b:dfd5:361:d391:368e]:4053 [2a01:f900:12:176::1]:15472\nESTAB 0 0 [2a10:ed40:9:b:dfd5:361:d391:368e]:4053 [2a01:f900:12:176::10]:15473\n'; }
    # shellcheck disable=SC2034
    kind=tcp role=entry peer=2a01:f900:12:176::1 port=4053 NET=""
    count_links
  )
  mkdir -p "$tmp/ad6en" "$tmp/ad6ex"
  v6_ad_ok=0
  (
    eval "$(sed -n '/^adopt_analyze_py() {/,/^}/p' ww-install.sh)"
    adopt_analyze_py "$tmp/v6-ir-tcp.json" "$tmp/ad6en"
    adopt_analyze_py "$tmp/v6-kh-rtmp.json" "$tmp/ad6ex"
  ) && {
    v_kind=""; v_peer=""; v_port=""; v_handbuilt=""
    # shellcheck source=/dev/null
    . "$tmp/ad6en/chain-1.env"
    [ "$v_kind" = tcp ] && [ "$v_peer" = "$v6_tr" ] && [ "$v_handbuilt" = 0 ] || v6_ad_ok=9
    # shellcheck source=/dev/null
    . "$tmp/ad6ex/chain-1.env"
    [ "$v6_ad_ok" = 0 ] && [ "$v_kind" = rtmp ] && [ "$v_peer" = "$v6_en" ] && [ "$v_port" = 4053 ] && [ "$v_handbuilt" = 0 ] && v6_ad_ok=1
  }

  if [ "$v6_helper_ok" = 1 ] && [ "$v6_mat_ok" = 1 ] && [ "$v6_rej_ok" = 1 ] \
     && [ "$v6_ips_ok" = 1 ] && [ "$v6_mix_rc" != 0 ] && [ "$v6_car_rc" != 0 ] \
     && printf '%s\n' "$v6_car_out" | grep -q 'requires an IPv4 peer' \
     && [ "$v6_cl" = 1 ] && [ "$v6_ad_ok" = 1 ]; then
    ok "IPv6 L4 carriers (helpers, dry-run, rejections, apply_ips/migration, count_links, adopt) pass"
  else
    bad "IPv6 L4 check failed: helper=$v6_helper_ok mat=$v6_mat_ok rej=$v6_rej_ok ips=$v6_ips_ok mix=$v6_mix_rc car=$v6_car_rc cl=$v6_cl ad=$v6_ad_ok"
  fi
else
  skip "port preservation checks (no python)"
fi

# --- General Software Testing Protocol rollout (2026-12-02): Layer 1 properties,
# Layer 0 preview purity, and the upgrade-migration matrix. Deterministic, no
# network, no real time; the sampled domains are fixed seed tuples below. ---
printf 'protocol property checks\n'

# Layer 1, property 1 (ping_net): the pair-wide /24 is a pure function of the
# tuple (entry-ip, exit-ip, port, kind). Both ends must derive the same subnet
# from their own role's argument order, re-running must not move it, every draw
# must land in the documented 172.32.10..250 range, and ping6 must not collide
# with ping on the same IPs+port (the kind is part of the tuple since 1.5.2).
pn_ok=0
(
  eval "$(sed -n '/^ping_net() {/,/^}/p' ww-install.sh)"
  ok_all=1
  for tup in \
    "192.0.2.150 192.0.2.126 8444 ping" \
    "192.0.2.183 192.0.2.141 2053 ping" \
    "198.51.100.7 203.0.113.9 4415 ping" \
    "198.51.100.7 203.0.113.9 2053 ping" \
    "198.51.100.7 203.0.113.9 4415 ping6" \
    "198.51.100.7 203.0.113.9 4415 ping6-6in4" \
    "1.2.3.4 5.6.7.8 9999 ping"; do
    # shellcheck disable=SC2086  # the tuple is fixed seed data, no quoting needed
    set -- $tup
    a=$(role=entry local_ip=$1 peer=$2 port=$3 kind=$4 ping_net)
    b=$(role=exit local_ip=$2 peer=$1 port=$3 kind=$4 ping_net)
    c=$(role=entry local_ip=$1 peer=$2 port=$3 kind=$4 ping_net)
    n=${a#172.32.}
    [ -n "$a" ] && [ "$a" = "$b" ] && [ "$a" = "$c" ] \
      && [ "$n" -ge 10 ] 2>/dev/null && [ "$n" -le 250 ] 2>/dev/null || ok_all=0
  done
  d1=$(role=entry local_ip=198.51.100.7 peer=203.0.113.9 port=4415 kind=ping ping_net)
  d2=$(role=entry local_ip=198.51.100.7 peer=203.0.113.9 port=4415 kind=ping6 ping_net)
  [ "$d1" != "$d2" ] || ok_all=0
  [ "$ok_all" = 1 ] || exit 1
) && pn_ok=1
if [ "$pn_ok" = 1 ]; then
  ok "ping_net: both ends agree, deterministic, in 172.32.10-250, ping6 separated from ping"
else
  bad "ping_net property failed"
fi

# Layer 1, property 2 (MTU arithmetic): default_mtu and core_mtu must agree with
# the table the pairing commands and the docs promise, and with what the dry-run
# matrix above actually emitted for every carrier on both roles.
mtu_ok=0
(
  # shellcheck disable=SC2317  # chk is called inside this subshell
  # shellcheck disable=SC2034  # kind/pkt_encrypt/MTU are read by the eval-ed helpers
  eval "$(sed -n '/^is_raw() /p;/^is_ping_kind() /p;/^is_tun_kind() /p;/^is_udp_kind() /p;/^default_mtu() {/,/^}/p;/^core_mtu() /p' ww-install.sh)"
  t_ok=1
  chk() { [ "$(kind=$2 pkt_encrypt=$3 default_mtu)" = "$1" ] || t_ok=0; }
  chk 1380 tcp off; chk 1380 udp off; chk 1380 raw off; chk 1380 ping off
  chk 1340 raw on; chk 1380 ping6 off; chk 1340 ping6-6in4 off; chk 1300 ping6-6in4 on
  [ "$(kind=udp MTU=1300 core_mtu)" = 1300 ] || t_ok=0
  [ "$(kind=udp core_mtu)" = 1380 ] || t_ok=0
  [ "$(kind=tcp core_mtu)" = 1500 ] || t_ok=0
  [ "$(kind=raw core_mtu)" = 1500 ] || t_ok=0
  [ "$t_ok" = 1 ] || exit 1
) && mtu_ok=1
mtu_mat_ok=0
if [ -f "$tmp/entry-tcp.json" ] && [ -f "$tmp/exit-ping6-6in4.json" ]; then
  if "$PY" - "$tmp" <<'CHK'; then mtu_mat_ok=1; fi
import json, os, sys
d = sys.argv[1]
exp = {"tcp": None, "udp": None, "enet": None, "gns": None, "rtmp": None,
       "esp": 1380, "99": 1380, "ping": 1380, "ping6": 1380, "ping6-6in4": 1340}
def tun_mtu(path):
    doc = json.load(open(os.path.join(d, path)))
    for n in doc["nodes"]:
        if n["type"] == "TunDevice":
            return n["settings"]["device-mtu"]
    return None
for c, want in exp.items():
    for role in ("entry", "exit"):
        got = tun_mtu(f"{role}-{c}.json")
        assert got == want, f"{role}/{c}: device-mtu {got} != {want}"
CHK
fi
if [ "$mtu_ok" = 1 ] && [ "$mtu_mat_ok" = 1 ]; then
  ok "MTU table: default_mtu/core_mtu agree with the dry-run matrix on every carrier, both roles"
else
  bad "MTU property: fn=$mtu_ok matrix=$mtu_mat_ok"
fi

# Layer 0 + Layer 1, property 3: the --upgrade preview stays pure over a whole
# BASE (every tunnel, the unit dir, nested files), and it announces the two
# migrations that otherwise land silently: the pre-1.6 ping schema and the udp
# datagram size. The stale shape is deliberate: a tunnel recorded on 1.6.0 whose
# nodes.json was never migrated (the fleet's missed-upgrade class).
upfx="$tmp/pure"; mkdir -p "$upfx/base/alpha" "$upfx/base/beta" "$upfx/base/pingold" "$upfx/units/waterwall@pingold.service.d"
printf 'role=entry\ncarrier=tcp\nworkers=1\nww_version=v1.5.2\nbin_sha=x\n' > "$upfx/base/alpha/install.conf"
printf '{"nodes":[{"name":"x","type":"TcpListener","settings":{}}]}\n' > "$upfx/base/alpha/nodes.json"
printf '{"misc":{"workers":1,"try-enabling-bbr":false},"log":{"path":"log/"}}\n' > "$upfx/base/alpha/core.json"
printf 'role=entry\ncarrier=udp\nworkers=1\nww_version=v1.5.2\nbin_sha=x\n' > "$upfx/base/beta/install.conf"
printf '{"nodes":[{"name":"x","type":"TcpOverUdpServer","settings":{}}]}\n' > "$upfx/base/beta/nodes.json"
printf '{"misc":{"workers":2,"mtu":1500,"try-enabling-bbr":false},"log":{"path":"log/"}}\n' > "$upfx/base/beta/core.json"
printf 'role=entry\ncarrier=ping\nnet=172.32.55\ntun=wwesp0\nworkers=1\nww_version=v1.6.0\nbin_sha=x\n' > "$upfx/base/pingold/install.conf"
cat > "$upfx/base/pingold/nodes.json" <<'JSON'
{ "nodes": [
    { "name": "carrier-in", "type": "RawSocket", "settings": { "capture-protocols": [1], "bypass-conntrack": true, "multi-queue": true, "opaque-flow-mode": "auto" }, "next": "ping-server" },
    { "name": "ping-server", "type": "PingServer", "settings": { "local-ipv4": "198.51.100.7", "peer-ipv4": "203.0.113.9", "ttl": 64, "tos": 0 }, "next": "carrier-tun" },
    { "name": "carrier-tun", "type": "TunDevice", "settings": { "device-name": "wwesp0", "device-ip": "172.32.55.1/24", "device-mtu": 1380 } }
] }
JSON
printf '{"misc":{"workers":1,"try-enabling-bbr":false},"log":{"path":"log/"}}\n' > "$upfx/base/pingold/core.json"
printf '[Service]\nExecStartPre=-/sbin/ip link delete wwesp0\n' > "$upfx/units/waterwall@pingold.service.d/tun.conf"
printf '#!/bin/sh\necho "Waterwall version 1.6.0"\n' > "$upfx/fake160"; chmod +x "$upfx/fake160"
before_sha=$(find "$upfx" -type f | sort | xargs cat | sha256sum)
pv2=$(WW_BASE="$upfx/base" WW_BIN="$upfx/fake160" WW_UNITDIR="$upfx/units" bash ww-install.sh --upgrade --dry-run </dev/null 2>&1) || true
pure_ok=0
[ "$(find "$upfx" -type f | sort | xargs cat | sha256sum)" = "$before_sha" ] && pure_ok=1
if [ "$pure_ok" = 1 ] \
   && printf '%s\n' "$pv2" | grep -q 'pingold .*ping 1.6 schema / bypass-conntrack removed' \
   && printf '%s\n' "$pv2" | grep -q 'beta .*udp datagram size 1500 -> 1380'; then
  ok "upgrade preview is pure over a whole BASE and labels the ping-1.6 and udp-mtu migrations"
else
  bad "upgrade preview purity/labels: pure=$pure_ok ping=$(printf '%s' "$pv2" | grep -c 'ping 1.6') mtu=$(printf '%s' "$pv2" | grep -c 'udp datagram size')"
fi

# 1.6.3: tcp-tune stays off so the binary leaves the operator's socket-buffer limits alone;
# 1.6.2 and older never get the key. A chain with a removed node is refused before a swap.
printf '#!/bin/sh\necho "Waterwall version 1.6.3"\n' > "$fx/fake163"; chmod +x "$fx/fake163"
printf '#!/bin/sh\necho "Waterwall version 1.6.2"\n' > "$fx/fake162"; chmod +x "$fx/fake162"
t163=$(bash ww-install.sh entry --carrier tcp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --dry-run --reality off --encrypt off --bin "$fx/fake163" </dev/null 2>&1) || true
t162=$(bash ww-install.sh entry --carrier tcp --peer 203.0.113.9 --port 4053 --pass abc123 --name zz --dry-run --reality off --encrypt off --bin "$fx/fake162" </dev/null 2>&1) || true
if printf '%s\n' "$t163" | grep -q '"tcp-tune": false' && ! printf '%s\n' "$t162" | grep -q 'tcp-tune' \
   && printf '%s\n' "$t163" | sed -n '/core.json ---/,/^-----/p' | sed '1d;$d' | "$PY" -c 'import json,sys; json.load(sys.stdin)'; then
  ok "core.json carries tcp-tune false on 1.6.3 only, and stays valid JSON"
else
  bad "tcp-tune: 163=$(printf '%s' "$t163" | grep -c 'tcp-tune') 162=$(printf '%s' "$t162" | grep -c 'tcp-tune')"
fi
tdx="$tmp/tune"; mkdir -p "$tdx/base/gone" "$tdx/base/fine" "$tdx/base/legacy"
for n in gone fine legacy; do
  printf 'role=entry\ncarrier=tcp\nworkers=1\nww_version=v1.6.2\nbin_sha=x\n' > "$tdx/base/$n/install.conf"
  printf '{"misc":{"workers":1,"try-enabling-bbr":true},"log":{"path":"log/"}}\n' > "$tdx/base/$n/core.json"
done
printf '{"nodes":[{"name":"x","type":"UdpStatelessSocket","settings":{}}]}\n' > "$tdx/base/gone/nodes.json"
printf '{"nodes":[{"name":"x","type":"TcpListener","settings":{}}]}\n' > "$tdx/base/fine/nodes.json"
printf '{"nodes":[{"name":"x","type":"IpOverrider","settings":{"direction":"up","mode":"source-ip","ipv4":"192.0.2.10"}}]}\n' > "$tdx/base/legacy/nodes.json"
tv=$(WW_BASE="$tdx/base" WW_BIN="$fx/fake162" WW_UNITDIR="$tdx/units" bash ww-install.sh --upgrade --dry-run --bin "$fx/fake163" </dev/null 2>&1) || true
tn=$(WW_BASE="$tdx/base" WW_BIN="$fx/fake162" WW_UNITDIR="$tdx/units" bash ww-install.sh --upgrade --dry-run --only fine --bin "$fx/fake162" </dev/null 2>&1) || true
if printf '%s\n' "$tv" | grep -q 'blocked.*update first: gone legacy' && ! printf '%s\n' "$tv" | grep -q 'update first:.*fine' \
   && printf '%s\n' "$tv" | grep -q 'fine .*tcp-tune' && ! printf '%s\n' "$tn" | grep -q 'blocked'; then
  ok "upgrade to 1.6.3 flags the removed node formats, adds tcp-tune, and a 1.6.2 target is not blocked"
else
  bad "removed-node guard: blocked=$(printf '%s' "$tv" | grep -c blocked) tune=$(printf '%s' "$tv" | grep -c 'tcp-tune') 162blocked=$(printf '%s' "$tn" | grep -c blocked)"
fi

printf 'static scan\n'
if ! "$PY" - ww-install.sh "$tmp/an.py" <<'SCAN'
import ast, builtins, re, sys
src = open(sys.argv[1], encoding="utf-8").read()
# 1. Check every embedded python heredoc (python3 ... <<'TAG') for undefined names
def py_undefined(code, label):
    tree = ast.parse(code, filename=label)
    defs = set(dir(builtins)) | {"__name__", "__file__", "__doc__"}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                defs.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defs.add(node.name)
            if hasattr(node, "args"):
                for arg in node.args.args + node.args.posonlyargs + node.args.kwonlyargs:
                    defs.add(arg.arg)
                if node.args.vararg:
                    defs.add(node.args.vararg.arg)
                if node.args.kwarg:
                    defs.add(node.args.kwarg.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            defs.add(node.id)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            defs.add(node.name)
        elif isinstance(node, ast.comprehension):
            for t in ast.walk(node.target):
                if isinstance(t, ast.Name):
                    defs.add(t.id)
    return sorted({n.id for n in ast.walk(tree)
                   if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in defs})

py_blocks = []   # (label, undefined names)
_l = src.split("\n"); _i = 0
while _i < len(_l):
    m = re.search(r"python3?.*<<-?\s*'([A-Za-z_][A-Za-z0-9_]*)'", _l[_i])
    if m:
        start = _i + 1; delim = m.group(1); _i += 1; body = []
        while _i < len(_l) and _l[_i].strip() != delim:
            body.append(_l[_i]); _i += 1
        label = f"{delim} (ww-install.sh:{start})"
        py_blocks.append((label, py_undefined("\n".join(body), label)))
    _i += 1

# 2. Strip heredoc bodies, comments, quoted spans and arithmetic before scanning shell code
lines = src.split("\n"); out = []; i = 0
while i < len(lines):
    out.append(lines[i])
    m = re.search(r"<<-?\s*'?([A-Za-z_][A-Za-z0-9_]*)'?", lines[i])
    if m:
        delim = m.group(1); i += 1
        while i < len(lines) and lines[i].strip() != delim:
            i += 1
        if i < len(lines):
            out.append(lines[i])
    i += 1
sh_raw = "\n".join(out)
sh_nocomment = re.sub(r"(?m)(^|\s)#.*$", "", sh_raw)

# Collect assigned/declared shell variables
sh_vars = {
    "PATH", "HOME", "USER", "SHELL", "EDITOR", "VISUAL", "TMPDIR", "RANDOM", "SECONDS",
    " IFS", "IFS", "NO_COLOR", "WW_SHA256",
}
for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)=", sh_nocomment):
    sh_vars.add(m.group(1))
for m in re.finditer(r"(?m)^\s*(?:local|declare)\s+(?:-[a-zA-Z]+\s+)*([^\n;#]+)", sh_nocomment):
    for tok in re.split(r"\s+", m.group(1).strip()):
        v = tok.split("=")[0].strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", v):
            sh_vars.add(v)
for m in re.finditer(r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b", sh_nocomment):
    sh_vars.add(m.group(1))
for m in re.finditer(r"\bread\s+(?:-[a-zA-Z0-9]+\s+)*([A-Za-z_][A-Za-z0-9_\s]*)", sh_nocomment):
    for v in m.group(1).split():
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", v):
            sh_vars.add(v)

# Also strip heredocs excluding unquoted EOF bodies? No, variable references inside unquoted heredocs
# AND outside heredocs should all resolve to sh_vars!
full_nocomment = re.sub(r"(?m)(^|\s)#.*$", "", sh_raw)
sh_undef = set()
for m in re.finditer(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", full_nocomment):
    v = m.group(1)
    if v not in sh_vars:
        sh_undef.add(v)
sh_undef -= {"WW_BASE", "WW_BIN", "WW_UNITDIR"}   # inputs from the environment (selftest overrides)

code = re.sub(r'"[^"\n]*"', '""', sh_nocomment)
code = re.sub(r"'[^'\n]*'", "''", code)
prev = None
while prev != code:
    prev = code
    code = re.sub(r"\$\(\((?:[^()\n]|\([^()\n]*\))*\)\)", "0", code)

defs = set(re.findall(r"(?m)^([a-z_][a-z0-9_]*)\(\)\s*\{", code))
WHITELIST = set("""install mv cp rm rmdir sed awk grep curl wget systemctl ip ss chmod mkdir cat printf echo
python3 sha256sum cut head tail unzip timeout flock exec shopt set local declare read case for
while if then else fi done do return exit shift trap command type source unset export eval kill
sleep seq od tr wc find date sort nproc mktemp xargs tee touch cmp ls basename dirname realpath id
iptables modprobe journalctl git ssh scp sshpass jq true false test diff stat nice nohup cksum
uname umask ping""".split())

call = re.compile(r"(?m)(?:^|[;|&({]|\b(?:do|then|else)\b)[ \t]*([a-z_][a-z0-9_]{3,})(?=[ \n])")
bad = []
for m in call.finditer(code):
    name = m.group(1)
    if name in defs or name in WHITELIST:
        continue
    near = sorted(d for d in defs if d.startswith(name) and d != name)
    if near:
        bad.append((name, near[0]))

rc = 0
for name, want in bad:
    print(f"  FAIL  truncated call '{name}' (did you mean {want}?)")
    rc = 1
if not bad:
    print("  ok    no truncated function calls")
for label, names in py_blocks:
    for name in names:
        print(f"  FAIL  undefined python name '{name}' in heredoc {label}")
        rc = 1
if not any(n for _, n in py_blocks):
    print(f"  ok    no undefined python names in {len(py_blocks)} embedded python heredocs")
for name in sorted(sh_undef):
    print(f"  FAIL  undeclared/truncated shell variable '${name}'")
    rc = 1
if not sh_undef:
    print("  ok    no undeclared/truncated shell variables")
sys.exit(rc)
SCAN
then
  fail=1
fi

printf '\n%s\n' "$([ "$fail" = 0 ] && echo "selftest passed" || echo "selftest FAILED")"
exit "$fail"
