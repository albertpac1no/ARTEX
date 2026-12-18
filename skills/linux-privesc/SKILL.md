---
name: linux-privesc
description: "Invoke when a shell/foothold on an authorized Linux host exists (ActionPolicy allow_foothold=true) and the goal is local privilege escalation to root or another user. Covers sudo/misconfig, SUID/SGID, capabilities, cron/systemd timers, writable paths, container escapes, kernel version checks and credential harvesting — low-impact checks first, changes recorded for cleanup."
---

# Linux privilege escalation (authorized, foothold-gated)

Ported from Cerberos post-exploitation guidance (Copyright (C) 2025 Keygraph,
Inc., AGPL-3.0-or-later).

## Before anything

- Confirm `action_policy`: `allow_foothold=true`. If `allow_lateral_movement`
  is false, stay on the same host. Obey `forbid_delete_operations` — never
  `rm` files you did not create.
- Identify the host and current context first:
  `id; hostname; uname -a; cat /etc/os-release; sudo -l -n`.
- Use one shell session with a log; for every escalation vector, note the
  command and output (fact evidence).
- Do not modify `/etc/passwd`, `/etc/shadow`, sudoers or systemd unit files
  without a plan to revert — record any change as a `cleanup_entry` fact via
  the `cleanup_manifest` tool.

## Enumeration checklist (fast, low-noise)

1. **Sudo** — `sudo -l`, version (`sudo -V`), sudoers rules, `LD_PRELOAD` /
   `sudoedit` / wildcard / NOPASSWD binaries; check known CVEs (CVE-2021-3156,
   CVE-2019-14287, CVE-2023-22809).
2. **SUID/SGID** — `find / -perm -4000 -o -perm -2000 -type f 2>/dev/null`;
   GTFOBins lookup; custom binaries first.
3. **Capabilities** — `getcap -r / 2>/dev/null` (`cap_setuid`, `cap_dac_read_search`, ...).
4. **Cron / timers** — `/etc/crontab`, `/etc/cron.{d,daily,hourly,weekly}`,
   `crontab -l`, `systemctl list-timers`, world-writable scripts invoked by root.
5. **Writable system paths** — PATH hijacking in root-run scripts, writable
   directories in `$PATH`, `.so` hijacking via `ld.so.conf.d`, `LD_LIBRARY_PATH`.
6. **Services** — readable `/etc/systemd/system/*.service`, writable unit
   files, running services as root (PostgreSQL, MySQL, Redis, Docker socket,
   Jenkins, Tomcat, screen/tmux sockets).
7. **Credentials on disk** — `.bash_history`, `.git-credentials`, `~/.ssh`,
   `.aws/credentials`, `.env`, config files, backups, `/var/backups`.
8. **Kernel / packages** — `uname -r`, distro version; only try kernel exploits
   when nothing userspace works (riskier: prefer a single attempt).
9. **Containers** — `/.dockerenv`, cgroup, mounted docker socket, privileged
   caps, host path mounts; escape only if policy allows lateral movement.

## Proving escalation

- Show `id` before and after; capture the exact command sequence.
- Prefer reversible steps; if you add a user or key, mark it in the cleanup
  manifest. Do not leave root shells, SUID copies or cron entries behind
  unless the finding requires persisting them; note each in the manifest.
- If you need a reverse shell, only when `allow_foothold` and the operator's
  egress rules permit; prefer a plain command output where possible.

## Report

- Classify: root escalation, credential exposure, misconfiguration, unauthorized
  access. Provide the reproduction and the suggested fix (e.g. `sudoers` hardening,
  remove stray capabilities, pin absolute paths in root scripts, upgrade sudo).
- Attach the exact command transcript and, where applicable, a `replay.sh` via
  the finding replay endpoint for web-accessible vectors.
