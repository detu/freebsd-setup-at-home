# FreeBSD Home Network Monitor: Per-Device Bandwidth + Intrusion Alerts

Nov 29, 2026

## Overview

The FreeBSD mini PC becomes your router, so every device's traffic passes its LAN port. ntopng shows bandwidth per device there, and Suricata raises alerts on the same port. Both watch the LAN side, so a device shows up by its own address rather than behind NAT.

```
Internet ── ISP router ──igc0── [ FreeBSD mini PC ] ──igc1── Switch / Wi-Fi AP ── Your devices
            (bridge or DMZ,       pf: firewall and NAT
             its Wi-Fi off)       dnsmasq: DHCP and DNS
                                  ntopng: bandwidth per device
                                  Suricata: intrusion alerts
                                          │
                                          ▼ alerts
                                  Your phone (ntfy, email)
```

Assumptions used throughout (change them to match your box):

| Item | Value |
| --- | --- |
| WAN port (to ISP router) | `igc0` (Intel i226-V) |
| LAN port (to switch / Wi-Fi AP) | `igc1` |
| LAN subnet | `192.168.10.0/24`, router at `192.168.10.1` |
| OS | FreeBSD 14.x, packages via `pkg` |
| ISP router | Bridge mode, or FreeBSD set as DMZ host; its Wi-Fi off |

Run `ifconfig` after installing to confirm the interface names. Intel i225/i226 cards appear as `igc`, i210/i211 as `igb`.

## Step 1: Base router

This turns the box into a NAT router with DHCP and DNS. Fixed DHCP leases give each device a stable IP and name, so the ntopng and Suricata screens read as "anna-phone" rather than an address.

1. Install the DHCP/DNS server:

```sh
pkg install dnsmasq
```

2. Put this in `/etc/rc.conf` (the `-rxcsum -txcsum -tso -lro` flags turn off NIC offloading on the LAN port, which IDS needs to see real packets):

```sh
hostname="gw"
ifconfig_igc0="DHCP"
ifconfig_igc1="inet 192.168.10.1/24 -rxcsum -txcsum -tso -lro"
gateway_enable="YES"
pf_enable="YES"
pflog_enable="YES"
dnsmasq_enable="YES"
```

3. Write `/etc/pf.conf`. The web UIs are reachable from the LAN only:

```
ext_if = "igc0"
int_if = "igc1"
lan    = "192.168.10.0/24"

set skip on lo
scrub in all
nat on $ext_if from $lan to any -> ($ext_if)

block in log all
pass out all keep state
pass in on $int_if from $lan keep state
```

4. Write `/usr/local/etc/dnsmasq.conf`. Add one `dhcp-host` line per device you want named (MAC from the device's Wi-Fi settings or `arp -a`):

```
interface=igc1
domain=home.lan
local=/home.lan/
expand-hosts
dhcp-range=192.168.10.100,192.168.10.200,12h
dhcp-option=option:router,192.168.10.1
dhcp-option=option:dns-server,192.168.10.1
dhcp-authoritative

# Fixed address + name per device
dhcp-host=aa:bb:cc:dd:ee:01,laptop,192.168.10.10
dhcp-host=aa:bb:cc:dd:ee:02,anna-phone,192.168.10.11
dhcp-host=aa:bb:cc:dd:ee:03,tv,192.168.10.20
```

5. Reboot, plug a laptop into the LAN side and check that it gets a 192.168.10.x address and can browse. `pfctl -s nat` and `pfctl -s rules` show the loaded rules.

Phones often use a random MAC per network. Turn that off for your home Wi-Fi on each device, or the fixed lease will not match.

## Step 2: ntopng for per-device bandwidth

ntopng shows live and historical traffic per host, per application (YouTube, Netflix, Zoom) and per country. ntopng needs Redis, so [both services are enabled](https://ntop.org/guides/ntopng/third_party_integrations/pfsense.html).

1. Install and enable:

```sh
pkg install ntopng redis
sysrc redis_enable="YES"
sysrc ntopng_enable="YES"
sysrc ntopng_flags="/usr/local/etc/ntopng.conf"
mkdir -p /var/db/ntopng && chown ntopng:ntopng /var/db/ntopng
```

2. Write `/usr/local/etc/ntopng.conf`:

```
-i=igc1
-m=192.168.10.0/24
-w=3000
-d=/var/db/ntopng
--community
--dns-mode=1
```

`-i` is the port to watch, `-m` marks your LAN as "local" so ntopng keeps per-device history, and `--dns-mode=1` resolves names for local hosts via dnsmasq.

3. Start the services:

```sh
service redis start
service ntopng start
```

4. Open `http://192.168.10.1:3000` from a LAN device. The first login is `admin` / `admin`, and ntopng then makes you set a new password.
5. Where to look:
   - **Hosts → Local Hosts**: every device, sorted by traffic. Click one for its graphs, applications and top peers.
   - **Dashboard → Top Local Talkers**: who is using the line right now.
   - **Interface igc1 → Applications**: traffic by service across the house.

The free Community edition keeps traffic graphs per host. Long flow history and some reports need the paid Pro edition.

## Step 3: Suricata for intrusion alerts

Suricata runs in IDS mode: it watches `igc1` and logs alerts, but never blocks traffic, so a false positive cannot break your internet. The FreeBSD rc script [needs `suricata_interface` set to start in IDS mode](https://git.disroot.org/kpriv/freebsd-ports/src/commit/d3fb702a50f1097bcf8df47186bf34e7dcb05218/security/suricata/files/pkg-message.in).

1. Install and enable:

```sh
pkg install suricata
sysrc suricata_enable="YES"
sysrc suricata_interface="igc1"
```

If `suricata-update` is not found afterwards, also run `pkg install suricata-update`.

2. Edit `/usr/local/etc/suricata/suricata.yaml`. Change these keys (search for each one):

```yaml
vars:
  address-groups:
    HOME_NET: "[192.168.10.0/24]"

default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

pcap:
  - interface: igc1
```

In the `outputs:` section, make sure `eve-log` is `enabled: yes` with `filename: eve.json`, and that `alert` is in its `types` list. That is the default.

3. Download the free Emerging Threats Open ruleset and check the config:

```sh
suricata-update
suricata -T -c /usr/local/etc/suricata/suricata.yaml -v
```

4. Start it and watch for alerts:

```sh
service suricata start
tail -f /var/log/suricata/fast.log
```

5. Cut the noise after the first few days. Put the SIDs of alerts you have checked and found harmless in `/usr/local/etc/suricata/disable.conf`, one per line, then run `suricata-update --disable-conf /usr/local/etc/suricata/disable.conf` and restart Suricata.

A home LAN at 1 Gbit/s is well within an N100/N150's reach. Check top after a day. If RAM is tight with ntopng and Suricata both running, 16 GB fixes it.

## Step 4: Alerts to your phone

There are two alert sources. ntopng covers traffic events such as a new device joining. Suricata covers attack signatures. Both can push to your phone.

**Suricata → phone via ntfy (free, no account):** install the ntfy app on your phone and subscribe to a hard-to-guess topic name, for example `gw-alerts-7f3k9q`.

1. Install the helpers:

```sh
pkg install jq curl
```

2. Create `/usr/local/sbin/suricata-alerts.sh`. It only forwards severity 1–2 (high and medium) alerts:

```sh
#!/bin/sh
TOPIC="gw-alerts-7f3k9q"
tail -F /var/log/suricata/eve.json | \
  jq --unbuffered -r 'select(.event_type=="alert" and .alert.severity<=2)
    | "\(.alert.signature) | \(.src_ip) -> \(.dest_ip):\(.dest_port)"' | \
  while read -r msg; do
    curl -s -H "Title: Suricata alert" -d "$msg" "https://ntfy.sh/$TOPIC" >/dev/null
    sleep 2
  done
```

3. Make it executable and start it at every boot by adding the `daemon` line to `/etc/rc.local`:

```sh
chmod +x /usr/local/sbin/suricata-alerts.sh
echo '/usr/sbin/daemon -r -P /var/run/suricata-alerts.pid /usr/local/sbin/suricata-alerts.sh' >> /etc/rc.local
sh /etc/rc.local
```

**ntopng → phone or email:**

1. In the ntopng web UI, open **Settings → Notifications** and add an **Endpoint**: Email (with your mail provider's SMTP server), Telegram, or a Webhook pointing at `https://ntfy.sh/gw-alerts-7f3k9q`.
2. Add a **Recipient** on that endpoint and choose the severities and categories to send.
3. Under **Settings → Checks**, turn on the host and network checks you care about, for example new devices appearing or a host's traffic going over a threshold.

The ntfy topic works like a password: anyone who knows its name can read your alerts. Use a long random name, or run your own ntfy server later.

## Step 5: Verify and maintain

**Test that it works:**

1. Bandwidth: start a video on one device. Within a minute, it should top **Hosts → Local Hosts** in ntopng.
2. Intrusion alert: from a LAN device, run `curl http://testmynids.org/uid/index.html`. Suricata should log "GPL ATTACK_RESPONSE id check returned root" in `/var/log/suricata/fast.log`, and your phone should get a push.
3. Packet drops: `grep kernel_drops /var/log/suricata/stats.log | tail -1` should stay at or near 0.

**Keep it running.** Add this line to `/etc/crontab`:

```
# Fresh Suricata rules every night
30  4  *  *  *  root  /usr/local/bin/suricata-update && /usr/sbin/service suricata restart
```

Then rotate the Suricata logs daily, keeping 7 days, by creating `/usr/local/etc/newsyslog.conf.d/suricata.conf`. Use `ls /var/run/suricata*` to confirm the pid file name:

```
/var/log/suricata/eve.json   644  7  *  @T00  JC  /var/run/suricata_igc1.pid  1
/var/log/suricata/fast.log   644  7  *  @T00  JC  /var/run/suricata_igc1.pid  1
/var/log/suricata/stats.log  644  3  *  @T00  JC  /var/run/suricata_igc1.pid  1
```

Once a month, update the system and packages: `freebsd-update fetch install`, then `pkg upgrade`, then reboot.

**If something is wrong:**

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| ntopng shows no hosts | Watching the wrong port | Check `-i=igc1` in `ntopng.conf`, then `service ntopng restart` |
| ntopng will not start | Redis down or its database corrupted | `service redis status`; stop Redis, move `/var/db/redis/dump.rdb` aside, start it again |
| Some devices never appear | They are on the ISP router's Wi-Fi | Turn that Wi-Fi off and connect them through the AP behind FreeBSD |
| No Suricata alerts at all | Offloading still on, or `HOME_NET` wrong | `ifconfig igc1` should not list TSO/LRO; check `HOME_NET` in `suricata.yaml` |
| Too many alerts | Noisy rules | Add their SIDs to `disable.conf` (Step 3.5) |
| No push on phone | Script not running or wrong topic | `pgrep -f suricata-alerts`; check the topic name in the app and the script |
