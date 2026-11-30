# Apache HTTP Server Troubleshooting Runbook

## [RB-APACHE-01] mod_jk Child WorkerEnv Error State
- **Symptoms**: `[error] mod_jk child workerEnv in error state 6` (or state `7`, `8`, `10`).
- **Root Cause**: The Apache `mod_jk` / `jk2` connector lost communication with the upstream Tomcat/AJP backend worker, or the shared scoreboard/channel state became desynchronized after a worker restart or socket timeout.
- **Resolution Steps**:
  1. Verify the upstream Tomcat/AJP service is running and listening on the configured AJP port (typically `8009`).
  2. Inspect `/etc/httpd/conf/workers2.properties` (or `workers.properties`) for mismatched worker host/port or `socket_timeout` settings.
  3. Perform a graceful Apache reload (`apachectl graceful`) after confirming backend AJP health; avoid hard kills unless scoreboard slots remain stuck.
- **Verification**: Confirm `[notice] workerEnv.init() ok` appears without subsequent `error state` entries.

## [RB-APACHE-02] jk2_init Child Scoreboard Slot Lookup Failure
- **Symptoms**: `[error] jk2_init() Can't find child <PID> in scoreboard` or `[error] mod_jk child init <PID> -2`.
- **Root Cause**: Worker child processes spawned or recycled faster than `jk2` scoreboard initialization expected, or stale scoreboard/lock files remain on disk under `/var/run/httpd/` or `/etc/httpd/logs/`.
- **Resolution Steps**:
  1. Check `MaxClients` / `ServerLimit` and `jk2` `shm` (shared memory) file path permissions.
  2. Stop Apache (`apachectl stop`), remove stale `jk2.shm` or scoreboard lock files if no `httpd` processes remain, and start Apache cleanly (`apachectl start`).
  3. Review `mod_jk` deprecation notes and plan migration from legacy `mod_jk2` to supported `mod_jk` or `mod_proxy_ajp`.
- **Verification**: `[notice] jk2_init() Found child <PID> in scoreboard slot <NUM>` logs cleanly on startup.

## [RB-APACHE-03] Directory Index Forbidden by Rule
- **Symptoms**: `[error] [client <IP>] Directory index forbidden by rule: /var/www/html/`.
- **Root Cause**: A client requested a directory path without an index file (`index.html` / `index.php`) while `Options -Indexes` is enforced in Apache configuration.
- **Resolution Steps**:
  1. Confirm whether directory listing is intentionally disabled for security (recommended for production).
  2. If a landing page is expected, deploy `index.html` into `/var/www/html/` or verify `DirectoryIndex` in `httpd.conf`.
  3. If automated scanners are probing `/`, rate-limit or block repeated offending clients via firewall or `mod_evasive`.
- **Verification**: HTTP requests to `/` return `200 OK` with expected content, or `403` scanners are blocked upstream.

## [RB-APACHE-04] Upstream Gateway Timeout or Worker Exhaustion
- **Symptoms**: `[error]` or `[crit]` entries mentioning `MaxRequestWorkers`, `proxy: error reading status line`, or `timeout waiting for output`.
- **Root Cause**: All Apache worker threads/processes are occupied waiting on slow upstream application responses or database locks.
- **Resolution Steps**:
  1. Check `mod_status` (`/server-status`) for workers stuck in `W` (Sending Reply) or `R` (Reading Request).
  2. Inspect upstream application thread dumps and database connection pool saturation.
  3. Tune `Timeout`, `ProxyTimeout`, and `MaxRequestWorkers` within available RAM limits.
- **Verification**: Active busy workers return below 70% of capacity and 504/502 error rates drop to zero.
