# Aurum NOX (aunox)

**Network Operations eXtensibility.** See who talks to whom on your network, and who
is attacking whom, live, from the Graylog servers you already run.

![The network graph: three sites, the Internet, one attacker outside and one inside](docs/images/graph.png)

NetFlow shows the traffic, logs show logins and DHCP leases. aunox is one container: no
database server, no agents, nothing installed on the Graylog hosts, no Graylog
credentials. An optional second container finds unusual messages in the logs.

> **Status: beta.** It runs in daily use on one network with Graylog 7. Other Graylog
> versions and ARM machines have not been tried yet. aunox only watches: it never blocks
> anything and never changes your routers or firewalls.

## What it does

**The graph**
- Hosts grouped by network, networks of one company or location outlined together.
  Circle size = connections, line thickness = bandwidth, line colour = kind of traffic.
- "Through routers" draws the way the traffic takes, through the routers that report it.
- Find box for names, addresses, services and networks; zoom, drag, right-click to
  rename a host or set its role.
- A host appears as soon as it gets a DHCP lease or logs in, before its first NetFlow record.
- Click a host for its own page: connections, bandwidth, peers, ports, problems, events.
- Named services: list full DNS names and see everyone who connects to them.
- 24 hours of history in fixed-size archives that survive restarts, about 35 MB for a
  network of 100 hosts.

**Detection, in seconds**
- Failed-login bursts, password spraying, one account tried from many addresses.
- Many attempts at the login page of a web application, and searches for pages that do not exist (IIS).
- Regular contacts to the Internet: the same address at even intervals for hours, as malware that waits for orders makes
  them. Shown as unusual, no alarm. Intervals under two minutes cannot be told from an open connection.
- Problems from Zabbix 7.0 or newer beside the traffic of the host (Settings → Optional → Zabbix).
- Vertical and horizontal port scans, counted by TCP flags when NetFlow carries them.
- A successful login after failed ones, or a scan and a login attack from one source, is
  raised to "serious" and stays until you dismiss it.
- Logins are read from SSH, Proxmox, MikroTik, Windows (Winlogbeat: 4625, 4771, 4624),
  Microsoft SQL Server (18456), Microsoft IIS (401.1) and PostgreSQL through Graylog Sidecar (pack 4),
  Nextcloud, Open WebUI and Zabbix logs.
- Microsoft 365 sign-ins, from the messages of cloudlogs2gelf (`log_source:m365`): counted by
  the time of the event, with higher limits for offices that share one address. The right
  password after repeated wrong ones is "serious" even if the second factor stopped it.
  Each tenant is a circle in the Internet cloud, gray when nobody signed in during the
  chosen period; Objects → Tenants links it to a site and
  lists the addresses its people usually sign in from.
- MITRE ATT&CK® technique labels. Alarms can be sent to Graylog or a webhook (off by default);
  they wait in aunox until the receiver has them.
- Few false alarms: NAT gateways, monitoring servers and your own scanners are exempted by
  role, and the extra connections of FTP and NFS are recognised.
- Learns normal traffic for 7 days, then marks what it has never seen before.

![Through routers: every site with its own router](docs/images/through-routers.png)

*Both pictures show invented networks.*

## What you need

- Routers, firewalls or hosts that can send **NetFlow v5 or v9** (IPFIX is not read yet).
- Servers and devices that send their logs to Graylog.
- Graylog 7: one you have, or a new one that the installer sets up beside aunox.

| | Memory | Disk | Processor |
|---|---|---|---|
| aunox with the detector | 2 GB | 20 GB | 2 cores |
| together with a new Graylog | 8 GB, better 16 | 60 GB or more | 4 cores with AVX (virtual machine: CPU type "host") |

## Install

On a Debian or Ubuntu machine, or a virtual machine on any hypervisor, with a fixed address:

```
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/azlatovic/aunox/main/install.sh)"
```

It asks one question:

| Answer | For whom |
|---|---|
| **1) aunox and a new Graylog** | you have no Graylog yet, or want a separate one for NetFlow |
| **2) aunox only** | you have a Graylog that receives NetFlow |

Without the question, for scripts:

```
curl -fsSL https://raw.githubusercontent.com/azlatovic/aunox/main/install.sh | sudo bash -s -- --with-graylog      # or --without-graylog
```

### 1) aunox and a new Graylog

This installs Docker, Graylog Open with its data node and MongoDB, aunox and the anomaly
detector, and connects them. At the end it prints both addresses and Graylog's password. Then:

1. Open `http://<address>:8090` and set the site name and the admin password.
2. Point your devices at the same address: syslog to port 514 (UDP or TCP), NetFlow v5 or v9
   to 2055/udp, Winlogbeat to 5044/tcp.
3. Name your networks on the Objects page. Networks seen in traffic are proposed.

**Your logs are in another Graylog already?** Then use the new one for NetFlow only. In aunox open
Settings → Connections, download `aunox-events` (Logs only), install it in the Graylog that holds the logs, and start its stream
`aunox events` there. To get the alarms there as well, enter that Graylog's address under Send
alarms and install its input as described below.

Logs may use half of the disk that was free; then the oldest are deleted. NetFlow makes many
messages, so look after a few days how far back they go: Graylog → System → Indices.

### 2) aunox only

Instead of the command above you can also use:

- **Proxmox VE:** download the repository to the host and run `bash deploy/proxmox.sh`. It creates one
  new LXC and changes nothing else; the options are listed in the file.
- **Anything with Docker Compose** (NAS, Portainer, cloud): `docker compose up -d --build` in the repository.

Open `http://<address>:8090`:

1. **Site and admin password.**
2. **Connect Graylog.** The settings page draws the connections: enter the addresses in the boxes. Two content packs
   stand above the Graylog they go on:

   | You have | Pack 1, NetFlow | Pack 2, Logs and alarms |
   |---|---|---|
   | one Graylog for everything | there | there too |
   | one Graylog for NetFlow, another for logs | on the NetFlow one | on the one with the logs |
   | one Graylog with NetFlow only | there | there too |

   Pack 2 sends the logs to aunox, takes its alarms back and mails them. Before you download it, enter the
   address of that Graylog and, if you want mail, the recipients (tab Alarms). It holds a key: delete the file after installing.

   In Graylog: System → Content Packs → Upload → Install. Graylog creates the new streams **paused**: open
   Streams and click **Start stream** on `aunox flows` / `aunox events`. The boxes turn green
   within seconds, and **Send a test** shows whether alarms arrive.

   A Graylog that `--with-graylog` installed has all of this already. More Graylogs with logs get the pack
   behind the link **Logs only**. For Microsoft 365 open that part of the scheme: it leads to
   [cloudlogs2gelf](https://github.com/azlatovic/cloudlogs2gelf), which brings its own pack.
   For SQL Server, IIS and PostgreSQL open **Optional → Applications**: pack 4 goes on the Graylog with the logs, then assign its
   configurations to the servers under System → Sidecars. The files are also in `graylog/sidecar`.
3. **Name your networks** on the Objects page.

### Later

**Update:** Settings → System → Updates shows a newer version and what it changes; click **Update**. Or run the same
command again. Data, settings and passwords are kept, and the old program stays in `/opt/aunox.bak-<time>`.

**Alarms by mail** are sent by Graylog. With a Graylog installed by aunox run
`sudo bash /opt/aunox/deploy/mail.sh`: it asks for your mail server and the recipients, installs the alerts
and sends a test mail. With your own Graylog set `transport_email_*` in its
`server.conf`; the alerts come with pack 2 if you entered recipients.

| Mail | When |
|---|---|
| `aunox: serious` | a login succeeded after guessing, or one source scanned and guessed passwords |
| `aunox: password guessing` | from inside, or against Microsoft 365; the same source at most once an hour |
| `aunox: scan from inside` | one of your own hosts scans; at most once an hour |
| `aunox: errors`, `aunox: silent` | a feed is missing, or aunox itself has stopped |

Scans and password guessing from the Internet raise alarms in aunox but no mail: they never stop.
If Graylog itself stops, nobody sends mail. Let your monitoring watch its port 9000.
Microsoft 365 no longer takes a user name and password for sending; use a relay or Graylog's OAuth 2.0 settings.

**Notes for devices**

- *UniFi gateways:* Settings → CyberSecure → Traffic Logging → NetFlow. Choose version **9** and
  sampling mode **Off**; with sampling most scans go unseen.
- *MikroTik:* IP → Traffic Flow, target version 9. Logs: System → Logging, action "remote".
- One device should send its flows once, not in two formats, or they are counted twice.

**Log anomaly detector (optional).** A second container beside aunox:

```
docker compose --profile detector up -d --build      # add it (at any time)
docker compose stop detector                         # and stop it again
```

It has no open port and needs no address or token: aunox passes every log on to
it over Docker's inner network and shows its findings on the graph and on the
host pages (Objects → Log sources links log names to hosts). It learns for
7 days before anything is marked. Its settings are in `detector.env`.

The same packs are in `graylog/` with `127.0.0.1` as default address; Graylog
asks for the address and port when you install them.

Everything aunox keeps is in the `/data` volume (`aunox.yaml`, `aunox.db`).
To move aunox to another host, copy the volume and start the container.

Change the admin password: **Settings → System → Password**. Forgotten: `docker exec -it aunox python -m app set-password`
asks for a new one. Both sign everyone else out, and neither needs a restart.

## Security notes

- The UI speaks plain HTTP. Keep port 8090 inside your management network, or put an HTTPS
  reverse proxy in front of it. Do not publish it on the Internet.
- Finish the setup page right after the start: until then anyone who can reach the page can
  set the admin password.
- There is one admin account. Wrong passwords are only slowed down, there is no lockout yet.
- **Update** on the settings page gives the container no rights on the server: it leaves an empty file, and the
  service `aunox-update` of the server then runs the installer from this repository. Nothing is updated by itself.
  Without that: `systemctl disable --now aunox-update.path` and delete `/var/lib/aunox-update/status/ready` (an
  installation by command sets it up again). Settings → System also switches the question to GitHub off.
- GELF over UDP has no authentication. List your Graylog servers in Settings → Allowed
  Graylog senders and restrict ports 12201 and 12202 to them with a firewall.
- Installed with Graylog: ports 9000, 514, 2055, 5044 and 12201/udp are open to the network as well, and
  Docker opens them past `ufw`. Keep the machine inside your network.
- aunox stores addresses, user names and login events of your network. Treat the `/data`
  volume, and screenshots, accordingly.

To report a vulnerability see [SECURITY.md](SECURITY.md).

## How data flows

```
routers --NetFlow--> Graylog --stream "aunox flows" + GELF UDP--> :12202  built-in Vector: filter, 10 s sums
servers --syslog---> Graylog --pipeline "aunox events" + GELF UDP--> :12201  built-in Vector:
                                                 logins, DHCP --> aunox (archives, rules, UI on :8090)
                                                 every log    --> detector --findings--> aunox
```

Graylog sends each log once and its outputs are UDP only, so aunox being down
never slows Graylog. The detector can also run without aunox: point the Graylog
output at its port 12210/udp and set `GELF_HOST` for the findings.

## Content packs

| Pack | Creates in Graylog | Changes existing objects |
|---|---|---|
| `aunox-flows` (pack 1) | stream "aunox flows" (messages with `nf_src_address`), GELF UDP output | no |
| `aunox-logs` (pack 2) | all of `aunox-events`, input "aunox alarms" (GELF HTTP, port 12203, asks for a key), with recipients also 5 alerts and the notification "aunox mail" | no |
| `aunox-applications` (pack 4) | Sidecar configurations `aunox-mssql`, `aunox-iis`, `aunox-postgresql-windows`, `aunox-postgresql-linux`; you assign them to servers | no |
| `aunox-events` (logs only) | 16 pipeline rules `aunox: …`, pipeline "aunox events" on the Default Stream, stream "aunox events", GELF UDP output | no; messages stay in the Default Stream |

The login rules recognise OpenSSH, Proxmox web, MikroTik (VPN, admin, failed)
and three web applications by their log names; adapt `graylog/rules/` to your
own applications and rebuild the pack with `python -m app pack events`.

## Settings

All settings have defaults; see `aunox.example.yaml`. Detection thresholds,
ignored ports and hosts, archive sizes and the UI language are set there.

## Development

```
pip install -r requirements.txt pytest
python -m pytest tests
AUNOX_DATA=./data python -m app serve      # Python flow engine when Vector is not installed
python3 tools/demo.py --seconds 120        # invented traffic, logins, DHCP and scans
```

The UI is plain HTML, CSS and JavaScript in `ui/`, no build step. Texts are in
`ui/i18n/en.json`; a new language is one more file.

Pull requests: see [CONTRIBUTING.md](CONTRIBUTING.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## License

MIT, see `LICENSE`. Third-party components: `THIRD_PARTY_LICENSES.md`.

Graylog, Proxmox, MikroTik and other names are trademarks of their owners. Aurum NOX is an
independent project and is not affiliated with them.
