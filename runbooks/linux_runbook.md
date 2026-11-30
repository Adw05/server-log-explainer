# Linux System Services Troubleshooting Runbook

## [RB-LINUX-01] Logrotate Abnormal Exit Alert
- **Symptoms**: `logrotate: ALERT exited abnormally with [1]`.
- **Root Cause**: A scheduled `logrotate` job failed due to a missing target log directory, invalid permissions/SELinux context, duplicate pattern matching in `/etc/logrotate.d/`, or a failing `postrotate` script (often triggered alongside `cyrus` or `httpd` cron runs).
- **Resolution Steps**:
  1. Run `logrotate -d /etc/logrotate.conf` (dry-run debug mode) to identify the exact failing stanza and config file.
  2. Verify ownership and permissions on `/var/lib/logrotate/status` and target log directories.
  3. Fix broken `postrotate` service reload commands or add `missingok` where optional service logs may be absent.
- **Verification**: `logrotate -v /etc/logrotate.conf` completes with exit code `0` and no `ALERT` messages.

## [RB-LINUX-02] FTP Daemon Connection Flood or Brute Force
- **Symptoms**: High volume of rapid `ftpd[<PID>]: connection from <IP>` bursts from single external hosts within the same second.
- **Root Cause**: Automated scanner or brute-force botnet opening concurrent FTP sessions to probe credentials or exhaust `xinetd`/`vsftpd` connection limits.
- **Resolution Steps**:
  1. Inspect active FTP connections and source IPs via `ss -tnp | grep :21` or firewall logs.
  2. Enforce `max_per_ip` and `max_clients` in FTP daemon config, or rate-limit port `21` via `iptables`/`nftables` or `fail2ban`.
  3. Disable plaintext FTP where possible and migrate clients to SFTP (`sshd`).
- **Verification**: Connection burst rate stabilizes and unauthorized external probes are dropped at the firewall.

## [RB-LINUX-03] Kerberos / klogind Authentication and Replay Cache Errors
- **Symptoms**: `klogind[<PID>]: Kerberos authentication failed` or `Authentication failed ... Permission denied in replay cache code` or `Software caused connection abort`.
- **Root Cause**: Stale or unwritable Kerberos replay cache (`/var/tmp/rcache` or `/tmp/krb5*`), clock skew exceeding 5 minutes between client and KDC, or invalid service principal keytab entries.
- **Resolution Steps**:
  1. Verify NTP time synchronization (`ntpq -p` or `chronyc tracking`) across the host and KDC.
  2. Check ownership and permissions on the Kerberos replay cache directory (`/var/tmp`) and `/etc/krb5.keytab`.
  3. Clear stale replay cache files owned by root if corrupted and test ticket acquisition with `kinit` / `klist -k`.
- **Verification**: `klogind` / Kerberos logins succeed without replay cache permission errors.

## [RB-LINUX-04] DNS named Notify Question Section Contains No SOA
- **Symptoms**: `named[<PID>]: notify question section contains no SOA`.
- **Root Cause**: A primary DNS server or misconfigured peer sent a malformed DNS `NOTIFY` packet lacking a Start of Authority (`SOA`) record, or an external scanner is sending crafted DNS packets.
- **Resolution Steps**:
  1. Check `/etc/named.conf` `allow-notify` ACLs so only authorized primary nameservers can send `NOTIFY` messages.
  2. Verify zone SOA records with `named-checkzone` on the primary server.
  3. Confirm firewall rules restrict unsolicited DNS control traffic.
- **Verification**: Malformed notify warnings stop appearing in `/var/log/messages`.

## [RB-LINUX-05] xinetd Connection Reset and SNMP/CUPS/udev Service Checks
- **Symptoms**: `xinetd[<PID>]: warning: can't get client address: Connection reset by peer`, `snmpd` unexpected packets, or `udev`/`cups` restart cycles.
- **Root Cause**: Clients or health probes closed TCP connections before `xinetd` completed `getpeername()`, or unauthorized hosts queried SNMP/local daemons.
- **Resolution Steps**:
  1. Verify `only_from` restrictions in `/etc/xinetd.d/*` and `/etc/snmp/snmpd.conf` community ACLs.
  2. Confirm `cups` or `udev` restarts align with planned maintenance or device hotplug events rather than crash loops.
  3. Review `dmesg` / `kernel` logs for underlying hardware or memory pressure if restarts are unexpected.
- **Verification**: Only authorized monitoring/management hosts reach `xinetd` and `snmpd` endpoints.
