# ww-install

A single-script installer and manager for reverse tunnels built on
[WaterWall](https://github.com/radkesvat/WaterWall).

Two servers make one tunnel:

- **entry**: listens. Users connect here.
- **exit**: dials the entry server and forwards traffic to a local service.

## Quick start

On both servers, as root:

```bash
curl -fsSLO https://raw.githubusercontent.com/retro1878/ww-install/main/ww-install.sh
```

```bash
bash ww-install.sh
```

Set up the **entry** server first. It prints a ready-made command to paste on the **exit** server.

Without the menu:

```bash
bash ww-install.sh entry --name t1 --peer <EXIT_IP> --carrier tcp --sni <WEBSITE>
```

## Requirements

- Linux with systemd, x86_64 or arm64, root access
- `curl`; `python3` is recommended (used for config checks)
- Raw and ping carriers also need `/dev/net/tun`, `iproute2` and `iptables`

## What it does

- Installs one WaterWall binary, pinned to a release and checked against its SHA-256
- Runs any number of independent tunnels, each as `waterwall@<name>.service`
- Carriers: TCP, UDP (KCP), ENet, GNS, RTMP, ICMP ping, or a raw IP protocol
- TLS camouflage (Reality) or AEAD encryption
- Health watchdog, live status view, MTU probe, speed test
- Changes tunnels in place, with backup and automatic rollback if the new config does not start
- Adopts hand-made WaterWall reverse tunnels

## Reality needs a cover website

With Reality on, you choose a real website with `--sni`. It must support TLS 1.3 and be
reachable from the entry server. Test one before installing:

```bash
bash ww-install.sh --check-cover --sni <WEBSITE>
```

There is no default. Set `WW_SNI` if you want one for your own servers.

## Options

```bash
bash ww-install.sh --help
```

`--dry-run` prints the configuration without installing anything.

If your servers cannot reach GitHub, point `WW_MIRROR_BASE` at a mirror that holds the
release zips named `<asset>-<version>.zip`, or pass a local binary with `--bin`.

## Tests

```bash
./selftest.sh
```

## License

MIT. WaterWall is a separate project with its own license; this script downloads it from
its official releases.
