#!/bin/sh
# Read-only questions to a real Linux system, before any rule is written (#481, #482, #483, #484, #485).
#
#   sh scripts/linux_probe.sh
#
# It runs as the current account, without sudo, and writes nothing. What could hold a secret is not printed: of a
# service or a cron line only the program is kept, never its arguments; of an account its name, its identifier and
# whether its password field is empty, never the field. POSIX sh: it also runs in the busybox of Alpine.
section() { printf '\n##### %s\n' "$1"; }
# the mode and the owner of what a path leads to: a symbolic link is followed and said, since what runs is its target
owner() {
  for path in "$@"; do
    [ -e "$path" ] || continue
    if [ -L "$path" ]; then printf '%s | %s -> %s\n' "$(stat -L -c '%a %U %G %F' "$path")" "$path" "$(readlink -f "$path")"
    else stat -c '%a %U %G %F | %n' "$path"; fi
  done
}
# the folders above an absolute path, up to the root. A path that is not absolute has none here: `dirname` of a
# bare name is ".", whose own is "." again, and the second run of this probe never ended on it.
above() {
  path=$1
  case "$path" in /*) ;; *) return 0 ;; esac
  while [ "$path" != "/" ]; do path=$(dirname "$path"); printf '%s\n' "$path"; done
}

section "system"
grep -E '^(ID|VERSION_ID|PRETTY_NAME)=' /etc/os-release 2>/dev/null
echo "kernel=$(uname -r) pid1=$(cat /proc/1/comm 2>/dev/null) uid=$(id -u)"
echo "systemd=$(systemctl is-system-running 2>&1 | head -1)"

section "kernel settings (#484)"
for key in kernel/randomize_va_space fs/protected_symlinks fs/protected_hardlinks fs/protected_fifos \
           fs/protected_regular fs/suid_dumpable kernel/yama/ptrace_scope kernel/kptr_restrict kernel/dmesg_restrict \
           kernel/unprivileged_bpf_disabled kernel/sysrq kernel/core_pattern; do
  if [ -r "/proc/sys/$key" ]; then printf '%s=%s\n' "$key" "$(head -c 60 "/proc/sys/$key" | head -1)"
  else printf '%s=ABSENT\n' "$key"; fi
done
echo "set by files under: $(ls /etc/sysctl.d /usr/lib/sysctl.d 2>/dev/null | tr '\n' ' ')"
# what the distribution's own files set: a container reads the kernel of the machine under it, so the values above
# are the runner's in the images. The files are the image's.
echo "-- what the files of the system set:"
grep -rsE '^[[:space:]]*(fs\.protected_(sym|hard)links|kernel\.yama\.ptrace_scope|kernel\.randomize_va_space|fs\.suid_dumpable)[[:space:]]*=' \
  /usr/lib/sysctl.d /lib/sysctl.d /etc/sysctl.d /etc/sysctl.conf 2>/dev/null | sort -u | head -20
echo "-- (end of the list)"

section "accounts (#483)"
echo "accounts=$(wc -l < /etc/passwd) passwd=$(owner /etc/passwd) | shadow=$(owner /etc/shadow)"
echo "password field: $(awk -F: '{ print ($2 == "" ? "EMPTY" : ($2 == "x" ? "x" : ($2 ~ /^[*!]/ ? "locked" : "other"))) }' /etc/passwd | sort | uniq -c | tr '\n' ' ')"
echo "uid 0: $(awk -F: '$3 == 0 { printf "%s ", $1 }' /etc/passwd)"
echo "empty password field: $(awk -F: '$2 == "" { printf "%s(shell %s) ", $1, $7 }' /etc/passwd)"
echo "shells: $(awk -F: '{ print $7 }' /etc/passwd | sort | uniq -c | sort -rn | head -6 | tr '\n' ' ')"

section "cron (#482)"
echo "daemon installed: $(for name in cron crond anacron fcron; do command -v "$name" 2>/dev/null; done | tr '\n' ' ')"
echo "daemon enabled: $(for unit in cron crond cronie anacron; do printf '%s=%s ' "$unit" "$(systemctl is-enabled "$unit" 2>/dev/null | head -1)"; done)"
owner /etc/crontab /etc/anacrontab /etc/cron.d /etc/cron.d/* /etc/cron.hourly /etc/cron.hourly/* /etc/cron.daily \
      /etc/cron.daily/* /etc/cron.weekly /etc/cron.weekly/* /etc/cron.monthly /etc/cron.monthly/* /etc/periodic \
      /etc/periodic/* /var/spool/cron /var/spool/cron/crontabs /etc/crontabs /etc/crontabs/*
echo "-- the program each line of a system crontab runs, and as whom (its first word only)"
for file in /etc/crontab /etc/cron.d/*; do
  [ -f "$file" ] && [ -r "$file" ] && awk -v file="$file" '
    /^[ \t]*(#|$)/ || /^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=/ { next }
    $1 ~ /^@/ { print file " | user=" $2 " | program=" $3; next }
    NF >= 7 { print file " | user=" $6 " | program=" $7 }' "$file"
done

section "services that run as root (#481)"
if [ "$(cat /proc/1/comm 2>/dev/null)" = "systemd" ]; then
  start=$(date +%s)
  # one property per line, a blank line between units; of ExecStart only path= is kept
  # without a pattern `systemctl show` answers for the manager itself: the first run listed no service
  timeout 60 systemctl show '*.service' --no-pager \
      --property=Id,User,ActiveState,UnitFileState,FragmentPath,ExecStart 2>/dev/null |
    awk -F= '
      function flush() { if (id != "") print id "|" (user == "" ? "root" : user) "|" active "|" state "|" fragment "|" program
                         id = user = active = state = fragment = program = "" }
      /^$/ { flush(); next }
      $1 == "Id" { id = $2 } $1 == "User" { user = $2 } $1 == "ActiveState" { active = $2 }
      $1 == "UnitFileState" { state = $2 } $1 == "FragmentPath" { fragment = $2 }
      $1 == "ExecStart" && program == "" { if (match($0, /path=[^ ;]+/)) program = substr($0, RSTART + 5, RLENGTH - 5) }
      END { flush() }' > /tmp/aisec-probe-services.$$
  echo "listed in $(( $(date +%s) - start )) s: $(wc -l < /tmp/aisec-probe-services.$$) services"
  echo "by user: $(cut -d'|' -f2 /tmp/aisec-probe-services.$$ | sort | uniq -c | sort -rn | head -8 | tr '\n' ' ')"
  echo "by state: $(cut -d'|' -f3 /tmp/aisec-probe-services.$$ | sort | uniq -c | tr '\n' ' ')"
  echo "as root, with a program: $(awk -F'|' '$2 == "root" && $6 != ""' /tmp/aisec-probe-services.$$ | wc -l)"
  echo "-- where the programs are: $(awk -F'|' '$2 == "root" && $6 != "" { n = split($6, p, "/"); print "/" p[2] "/" p[3] }' /tmp/aisec-probe-services.$$ | sort | uniq -c | sort -rn | head -8 | tr '\n' ' ')"
  echo "-- where the unit files are: $(awk -F'|' '$5 != "" { n = split($5, p, "/"); print "/" p[2] "/" p[3] "/" p[4] }' /tmp/aisec-probe-services.$$ | sort | uniq -c | sort -rn | head -6 | tr '\n' ' ')"
  echo "-- programs that are not an absolute path: $(awk -F'|' '$2 == "root" && $6 != "" && $6 !~ /^\// { printf "%s(%s) ", $6, $1 }' /tmp/aisec-probe-services.$$ | cut -c1-300)"
  echo "-- programs, unit files and the folders above them that are not root's, or that group or other may write:"
  awk -F'|' '$2 == "root" { if ($6 ~ /^\//) print $6; if ($5 ~ /^\//) print $5 }' /tmp/aisec-probe-services.$$ | sort -u |
    while IFS= read -r path; do printf '%s\n' "$path"; above "$path"; done | sort -u |
    while IFS= read -r path; do [ -e "$path" ] && stat -L -c '%a %U %G %F | %n' "$path"; done |
    awk '{ mode = $1; group = substr(mode, length(mode) - 1, 1); other = substr(mode, length(mode), 1)
           if ($2 != "root" || group ~ /[2367]/ || other ~ /[2367]/) print }' | head -30
  echo "-- (end of the list)"
  rm -f /tmp/aisec-probe-services.$$
else
  echo "systemd is not the first process here: no service is listed"
fi

section "automatic security updates (#485)"
echo "apt periodic: $(apt-config dump 2>/dev/null | grep -E '^APT::Periodic::(Enable|Update-Package-Lists|Unattended-Upgrade|Download-Upgradeable-Packages) ' | tr '\n' ' ')"
echo "unattended-upgrades package: $(dpkg-query -W -f='${db:Status-Abbrev}' unattended-upgrades 2>/dev/null || echo 'not known to dpkg')"
echo "dnf-automatic package: $(rpm -q dnf-automatic dnf5-plugin-automatic 2>/dev/null | tr '\n' ' ')"
echo "dnf automatic settings: $(grep -hsE '^[[:space:]]*(apply_updates|upgrade_type)[[:space:]]*=' /etc/dnf/automatic.conf /etc/dnf/dnf5-plugins/automatic.conf 2>/dev/null | tr '\n' ' ')"
echo "timers: $(for unit in apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer transactional-update.timer; do printf '%s=%s ' "$unit" "$(systemctl is-enabled "$unit" 2>/dev/null | head -1)"; done)"
