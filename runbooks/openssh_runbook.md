# OpenSSH & PAM Authentication Troubleshooting Runbook

## [RB-OPENSSH-01] Repeated SSH Authentication Failures & Brute-Force Probing
- **Symptoms**: High-frequency `sshd(pam_unix)[<PID>]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=<HOST> user=<USER>` or `check pass; user unknown`.
- **Root Cause**: Automated SSH brute-force / credential-stuffing attacks targeting privileged or common accounts (`root`, `test`, `admin`, `guest`) or non-existent usernames.
- **Resolution Steps**:
  1. Disable direct root login (`PermitRootLogin no`) and password authentication (`PasswordAuthentication no`) in `/etc/ssh/sshd_config`, enforcing SSH key-based auth.
  2. Deploy and enable `fail2ban` (or `sshguard`) jail for `sshd` to automatically ban offending source IPs after 3–5 failed attempts.
  3. Restrict SSH port `22` access via security groups/firewall (`AllowUsers` / bastion VPN) and reload `sshd` (`systemctl reload sshd`).
- **Verification**: Unauthorized `authentication failure` bursts drop sharply and banned hosts are listed in `fail2ban-client status sshd`.

## [RB-OPENSSH-02] Privileged su / PAM Session Hygiene
- **Symptoms**: Frequent `su(pam_unix)[<PID>]: session opened for user <USER> by (uid=0)` or `login(pam_unix)` root TTY logins (`ROOT LOGIN ON tty2`).
- **Root Cause**: Automated cron scripts (e.g., `cyrus`, `news`) invoking `su` as root, or direct local/console `root` logins bypassing `sudo` audit trails.
- **Resolution Steps**:
  1. Verify scheduled cron jobs in `/etc/cron.*` match expected service accounts (`cyrus`, `news`) and were not altered unexpectedly.
  2. Replace interactive `su` usage by operators with scoped `sudo` rules so every privileged command is audited in `/var/log/secure`.
  3. Restrict direct root console logins via `/etc/securetty` and monitor unexpected `tty` root sessions.
- **Verification**: Only expected scheduled service transitions appear, and human admin elevation is logged via `sudo`.

## [RB-OPENSSH-03] GDM / Local PAM Authentication Failures
- **Symptoms**: `gdm(pam_unix)[<PID>]: authentication failure` or `gdm-binary[<PID>]: Couldn't authenticate user`.
- **Root Cause**: Failed desktop/display-manager login attempts, expired local account passwords, or misconfigured `/etc/pam.d/gdm` stack.
- **Resolution Steps**:
  1. On headless production servers, disable `gdm` / graphical target (`systemctl set-default multi-user.target`) to reduce attack surface.
  2. If local GUI login is required, verify user lock status (`passwd -S <user>`) and PAM module configuration in `/etc/pam.d/gdm`.
- **Verification**: Unnecessary display manager services are disabled or local authentication succeeds cleanly.
