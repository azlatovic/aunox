# Changelog

## 0.20.1 - 2027-01-02
- The triangle of a Zabbix problem stands over the circle and is never smaller than 13 px on the screen. It was half hidden behind the circle and hard to find in a large network.
- A page that stays open loads itself anew after an update, instead of going on with the old scripts.
- `aunox-iis`: missing pictures, scripts and PDF files are no longer sent, aunox did not count them anyway.
- Settings, Applications: "last heard" instead of "last failed login", which was also shown for other lines.
- After this update: nothing to change in Graylog. To send less from IIS, replace the text of `aunox-iis`.

## 0.20.0 - 2027-01-02
- Logins through web pages on IIS. Which pages take logins is a list in Settings → Optional → Applications; aunox proposes what it sees in the log. Where a page answers 401 to a wrong password, these are failed logins like any other, and a login that works after eight wrong ones is Serious. Where it always answers 200, ten attempts from one address in five minutes raise an alarm.
- Search for pages that do not exist: twenty different ones from one address in five minutes are Reconnaissance. Missing pictures, scripts and the like do not count, nor do search engines.
- The requests in the log of IIS no longer go to the log anomaly detector.
- After this update: with IIS, replace the text of `aunox-iis` in Graylog (System → Sidecars) by the new one, or install pack 4 again.

## 0.19.0 - 2027-01-02
- Settings in four tabs: Connections (packs 1 and 2, feeds, senders), Optional (Microsoft 365, applications, Zabbix, log anomaly detector), Alarms (Graylog, mail, webhook) and System (updates, password, storage). Every optional part says whether it is used and when it was last heard. A dot on a tab shows that something there needs a look: a source that fell silent, an alarm that cannot be sent, a new version. Nothing was removed and no setting changes.
- After this update: nothing to change in Graylog. Optional parts show "not used" until their next message.

## 0.18.1 - 2027-01-02
- After an update the browser could go on with the old scripts until Ctrl+F5: parts of a page were there but did nothing, such as the check box under Updates. Now every page brings the scripts of its own version.
- After this update: nothing to change in Graylog.

## 0.18.0 - 2027-01-02
- Regular contacts to the Internet: a machine that calls the same address at even intervals for hours, with little data, which no other machine of yours uses. Malware that waits for orders does that, and so do cloud devices, so aunox learns the ones it finds during the first 7 days. After that a new one is marked as unusual, without alarm and mail. All of them are on the host page under Learned traffic, with Normal and Not normal.
- Problems from Zabbix on the host page and as a small triangle on the graph. Zabbix sends them to Graylog with a media type you download in Settings → Zabbix. Optional, and no mail: Zabbix sends its own.
- After this update: nothing to change in Graylog. Regular contacts are learned anew for 7 days.

## 0.17.0 - 2027-01-02
- Update from the page: Settings → Updates shows a newer version and what it changes, and installs it on a click. Nothing is updated by itself. The container gets no rights on the server; a small service of the server does the work, with the same installer as before.
- After this update: run the installation command once by hand, it sets that service up. Nothing to change in Graylog.

## 0.16.1 - 2027-01-02
- Change the admin password in Settings → Password, or with `docker exec -it aunox python -m app set-password` if it is forgotten. Both sign all other browsers out. No restart is needed; `reset-password` needed one and did not say so.
- IIS: a wrong password with Windows authentication (NTLM, Kerberos) is logged as 401.1 with 2148074252, not 1326. The Sidecar configuration left such lines out and aunox did not count them; now both do. Replace the text of `aunox-iis` if you use it.
- Sidecar configurations for IIS and PostgreSQL: log files under 1 KB are read too. Newer versions of Filebeat wait until a file is larger, so on a quiet server the first failed logins of a day could be missing.

## 0.16.0 - 2026-12-30
- Learned traffic is on the host page: see what aunox knows a host does, and take back what it should not have learned ("Not normal"). What you mark by hand is kept for a year (`keep_marked_days`), no longer for 30 days.
- Admin access: SSH, RDP, WinBox, VNC, WinRM and Proxmox (`admin_ports`) between machines no longer become normal by themselves on the second day; they stay under Unusual, listed first in its right-click menu, until you mark them as normal. No alarm, no mail.
- Pack 4, applications: configurations for Graylog Sidecar that collect failed logins of SQL Server, IIS and PostgreSQL. aunox reads failed logins of IIS (Windows and Basic authentication) and PostgreSQL.
- Panels: the Internet is compact. Equal names, and addresses without a name in one /16, are one entry with a count; click it for the addresses. Names stand beside the circles. Attackers, unusual hosts, your own services and Microsoft 365 always stand alone.
- Events a collector delivers more than an hour late are not counted as attacks, so a collector that was just installed raises no false alarm.

## 0.15.0 - 2026-12-30
- Logins to Microsoft SQL Server: failed ones (18456) count for password guessing, spraying and attacks on one account, with the instance and the reason. `graylog/sidecar/aunox-mssql.yml` is the Sidecar configuration that collects them. A right password for a database that is not available is listed, but is no failed login.

## 0.14.3 - 2026-12-30
- Log anomaly detector (0.6.1): one long log line with many numbers and a blank at the end could keep it busy for good; it then found nothing any more. Such a line now takes no time. Should it ever be stuck for ten minutes, it writes down where and starts again.
- aunox reports a detector that is silent for more than two hours as a fault, so the alert "aunox: errors" sends mail.
- Ring and Separate: networks with up to 40 normal hosts keep their names (was 20).
- Settings, Microsoft 365: when cloudlogs2gelf runs on the server of Graylog, the address to enter there is 127.0.0.1, because the input of its pack listens only there.

## 0.14.2 - 2026-12-29
- Graph: a Microsoft 365 tenant stays visible for 7 days after its last sign-in. Without sign-ins in the chosen period it is gray, and says when the last one was.

## 0.14.1 - 2026-12-29
- Settings: the connections are a scheme. Each content pack stands above the Graylog it goes on, with what it contains, and the addresses are entered in the boxes. The boxes say whether messages arrive. A part for Microsoft 365 leads to the page of cloudlogs2gelf and shows the address to enter there.
- The address of aunox is stored on the server, no longer in the browser.

## 0.14.0 - 2026-12-29
- Two content packs instead of four. Pack 1 for the Graylog that receives NetFlow, pack 2 for the one with the logs: it sends them to aunox, brings the input for the alarms and, with recipients, the alerts that send mail. One Graylog gets both. Installed packs keep working; before you install pack 2 on a Graylog that has "Aurum NOX events", "alarms" or "mail", uninstall those there.

## 0.13.0 - 2026-12-29
- Ports are shown with their protocol, in every list: `443/tcp`, `21116/tcp+udp`, `ping`, and other ICMP as `icmp type/code`. Traffic recorded before this update, other than that of the last hour, shows the port alone until it is older than the chosen period.

## 0.12.1 - 2026-12-29
- No false scan when a server is down for a moment: the router's "host unreachable" messages to its clients (ICMP errors, shown as port 769) were counted as a scan from the server's address. ICMP errors are now ignored; pings still count.
- The page of an attacker lists an alarm once, not once more for every target.

## 0.12.0 - 2026-12-29
- Mail on alerts, sent by Graylog. New content pack "Aurum NOX mail" with five alerts and one mail notification: Settings → Send alarms → Mail to. For the Graylog that aunox installs, `deploy/mail.sh` sets the mail server, installs the pack and sends a test mail.
- Scans by your own hosts always go to Graylog, whatever level is chosen for it.
- Alarms carry `aunox_inside` (yes/no: the source is one of your own hosts) and `aunox_link` (its page in aunox).

## 0.11.4 - 2026-12-29
- After a scan or a burst of unusual traffic the drawing stayed stretched: networks became small again, but stood where they had been pushed. Now everything is laid out anew by itself, once, when that makes the drawing clearly smaller: ten minutes after it has calmed down, right after you mark unusual traffic as normal, and when the page is opened. Not while you are zoomed in or pointing at something. All views.
- Ring and Separate: the virtual machines of a hypervisor stand in rows in a box that is only as big as they need, and the other hosts close around it. Before, a wide empty belt around the box pushed them into a ring at the edge.

## 0.11.3 - 2026-12-28
- A scan with nmap no longer draws addresses where nobody is. Refused connections, lone ACK packets (nmap sends them to find hosts), pings without an answer and one-way UDP used to count as answered. Now they make neither a host nor new behaviour; the alarm still counts every address, and traffic between hosts that are known to talk is counted as before.
- A SYN always comes from the client, also between two high ports: a scan of high ports no longer looks as if the scanned hosts had started it.
- Leftovers of scans of the last 30 days (addresses and "Unusual") are forgotten once, at the first start. Nothing is marked as normal by that: what was real comes back with its next connection.
- Panels: names in a crowded Attack or Unusual panel no longer cover each other; the attackers stand first, with their names.

## 0.11.2 - 2026-12-28
- The Internet cloud no longer reaches over the networks beside it and is no longer cut off at the edge (all views).
- Panels: hosts on the Internet stand in rows with their full names, which no longer cover each other, and the cloud is drawn closely round them.
- Panels: names of gateways are written only where they cover nothing else (or while you point at their traffic), and gateways no longer sit on the title of a network.
- Panels: in a panel with more than 60 hosts, those with a name have rows of their own and show it.

## 0.11.1 - 2026-12-28
- Right click on the "Unusual" button above the graph: "Mark everything unusual as normal", for all networks at once and also outside the chosen period. It shows how much that is and asks once more. What turned up after the picture was loaded stays unusual, and so do alarms of attacks.

## 0.11.0 - 2026-12-28
- Panels: networks, routers and sites are packed as rectangles, so the drawing has far fewer empty places and an even density. A network is only as wide as its hosts need, a long title is written in two lines, and a site has a rectangular outline. Up to 60 hosts in one panel keep their names (was 40).
- Panels, "Through routers": a network that appears or goes no longer rearranges the whole drawing, and neither does opening the page again.
- Right click on a network (or its Unusual panel): "Mark all unusual here as normal". It learns the new behaviour of exactly the hosts listed in the menu as normal and dismisses their log findings; alarms of attacks stay.
- "Zoom to area": a button for what Shift and the mouse did before. The rectangle can now also start on a host.

## 0.10.1 - 2026-12-28
- Names under the hosts are shorter in every view: an address shows its last two parts (..100.25, the title of the network gives the rest) and a long name its first 15 characters. Point at a host to see all of it. Hosts on the Internet keep their full address and name.
- Panels take about half the room: rows and columns are closer together, and among the normal hosts those with a name come first, then the addresses.
- Group by state: "Off" is now called "No grouping".

## 0.10.0 - 2026-12-28
- "Group by state" has a fourth choice, Panels: every network is a rounded rectangle with its hosts in rows, one panel for the normal ones, one for each hypervisor with its virtual machines, and one each for attack, unusual and new while there are any. It works in both views, with and without "Through routers". Off, Ring and Separate look as before.
- In Panels a host keeps its place when others come, go or change state. More than 40 hosts in one panel stand close together and show their names when you zoom in or point at them.

## 0.9.1 - 2026-12-28
- Group by state: hypervisors with a single normal virtual machine no longer cover other hosts, and several hypervisors in one network always get enough room.
- Names of hosts that stand close together no longer cover each other when you zoom in: as many are shown as there is room for.

## 0.9.0 - 2026-12-27
- "Group by state" on the graph (Off, Ring, Separate): hosts under attack, unusual or new stand apart from the normal ones, on a ring around them or each state in a circle of its own, with the number of hosts. The browser remembers the choice; Ring is the default.
- More than 20 normal hosts in a network move closer together and show their names when you zoom in or point at them. Networks with many hosts are arranged much faster.

## 0.8.9 - 2026-12-27
- A machine that sends NetFlow about itself (softflowd, winflowd) is no longer drawn as a router until it has said enough: a router is drawn only once a device has reported other people's traffic. Traffic between neighbours that its network card overhears does not make it a router either.

## 0.8.8 - 2026-12-26
- Several open aunox tabs no longer block each other: a browser opens at most six connections to one server, and every tab held one for good. Now only the tab that can be seen does.
- Broadcast messages no longer look like a port scan from the broadcast address (seen with devices that look for others on a high port). This also covers networks that are not /24, once they are entered under Objects.
- Objects > Networks says that networks of any size can be entered.
- Installer: the question about Graylog also works with sudo-rs, the sudo of Ubuntu 26.04 (new command in the README), and never waits longer than a minute.

## 0.8.7 - 2026-12-26
- Installation with one command straight from GitHub (`install.sh`).
- It asks whether to install Graylog Open on the same machine too (`--with-graylog` answers beforehand) and connects it: inputs for syslog, NetFlow and Beats, content packs, started streams, alarms, and a limit on the disk space for logs.
- The installer waits for a system that is still updating itself, and uses the packages of the distribution where Docker has none yet.
- Open WebUI logins are recognised by their address, whatever the log name is (events pack revision 4).

## 0.8.6 - 2026-12-25
- Alarms to Graylog over GELF HTTP: an alarm counts as delivered only when Graylog answers 202. Until then it waits in the database and is tried again for a day, also after a restart. Webhooks use the same outbox.
- The input for it comes as a content pack made by aunox, with a key of its own ("New key" replaces it).
- A status message every 5 minutes, so that Graylog can tell when aunox has stopped or gets no data.
- Alarms carry `log_source`, `tenant`, `tenant_id`, `user`, `src_ip`, `event_time` and `aunox_alarm_id`.
- What aunox sends to Graylog never comes back as a log (events pack revision 3).

## 0.8.5 - 2026-12-25
- The outline of a site no longer disappears when a network next to it grows; neighbours move aside just enough.
- A router belongs to the site whose networks it is the gateway of, also when it reports from a tunnel address.

## 0.8.4 - 2026-12-25
- Sign-ins to Microsoft 365 have a colour of their own, and their lines are thicker the more sign-ins come from an address, known or not.
- An address that several people sign in from shows how many, and is always drawn, also when it is not among the ten busiest.

## 0.8.3 - 2026-12-25
- A Microsoft 365 tenant has a page of its own: sign-ins over time, addresses, users and when the collector last reported, instead of traffic it does not have.

## 0.8.2 - 2026-12-24
- A circle for every Microsoft 365 tenant in the Internet cloud, with lines from the addresses that sign in most. Learned offices are shown by the name of the company.
- Objects → Tenants: learned sign-in addresses with "Not ours", and counters of what arrived.
- Repeated messages are recognised for 15 days, also after a restart.

## 0.8.1 - 2026-12-24
- Microsoft 365: an office is learned even if people there mistype their password, and an attacker who guesses several passwords does not become an "office".

## 0.8.0 - 2026-12-24
- Microsoft 365 sign-ins delivered by cloudlogs2gelf: failed logins, password spraying (also slow), one account from many addresses, a guessed password. Rules work on the time of the event and allow for late and repeated messages.
- Objects → Tenants: which site a Microsoft 365 tenant belongs to.
- Microsoft 365 messages no longer go to the log anomaly detector.

## 0.7.2 - 2026-12-24
- The extra connections of FTP and NFS between two machines with an established session are no longer taken for a port scan.
- The server side of NFS traffic is recognised correctly.

## 0.7.1 - 2026-12-23
- "Through routers" keeps each site together with its routers; a router's site can be changed by right-click.

## 0.7.0 - 2026-12-23
- Windows logins through Winlogbeat (4625, 4771, 4624) and the snap version of Nextcloud.
- New rule: one account tried from many addresses, counted per site.
- Sites: networks of one company or location are outlined together.
- Fixed: log messages with list fields were dropped before they reached the detector.

## 0.6.x - 2026-12-23
- The log anomaly detector runs beside aunox in the same Compose file, without a token or an open port.
- Install scripts for Debian and Ubuntu and for Proxmox VE.

## 0.5.0 - 2026-12-23
- MITRE ATT&CK labels, Objects page, alarms to Graylog or a webhook.

## Earlier
- 0.3: learned normal traffic, "Through routers", hypervisors, named services, find box, alarm levels.
- 0.2: first version: graph, host pages, archives, content packs, login and scan rules.
