#!/system/bin/sh
#
# hide_verify.sh — Verify system_hardware_io module is working.
#
# Usage:
#   adb shell sh /data/local/tmp/hide_verify.sh
#
# The script tests each hiding dimension as a whitelisted UID
# (simulated by running as a shell user UID >= 10000 or by
#  reading with an app context via run-as).

set -e

PASS=0
FAIL=0
TOTAL=0

green()  { echo "[PASS] $*"; PASS=$((PASS + 1)); }
red()    { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }
total()  { TOTAL=$((TOTAL + 1)); }

section() {
	echo ""
	echo "=== $1 ==="
}

# ---------- File hiding ----------

section "File Hiding"

total; ls /data/adb/ 2>/dev/null | grep -q "ksu" && red "ls /data/adb/ shows ksu" || green "ls /data/adb/ hidden"
total; stat /data/adb/ksu 2>/dev/null && red "stat /data/adb/ksu succeeded" || green "stat /data/adb/ksu returns ENOENT"
total; cat /data/adb/ksu/modules.list 2>/dev/null && red "cat modules.list succeeded" || green "cat modules.list blocked"

# ---------- Process hiding ----------

section "Process Hiding"

total; ps -A 2>/dev/null | grep -qi "ksud" && red "ps shows ksud" || green "ksud process hidden"
total; ls /proc/ 2>/dev/null | grep -qi "ksu" && red "/proc contains ksu entries" || green "/proc ksu entries hidden"

# ---------- Mount hiding ----------

section "Mount Hiding"

total; cat /proc/self/mounts 2>/dev/null | grep -qi "/data/adb/ksu" && red "mounts shows ksu" || green "ksu mounts hidden"
total; cat /proc/1/mountinfo 2>/dev/null | grep -qi "/data/adb/ksu" && red "mountinfo shows ksu" || green "mountinfo ksu hidden"

# ---------- Network hiding ----------

section "Network Hiding"

# Check if any KSU port is visible in /proc/net/tcp
total; cat /proc/net/tcp 2>/dev/null | grep -qi "ksu" && red "tcp shows ksu" || green "tcp ksu hidden"

# ---------- Props hiding ----------

section "Props Hiding"

total; getprop ro.debuggable 2>/dev/null | grep -q "0" && green "ro.debuggable=0" || red "ro.debuggable is not 0"
total; getprop ro.secure 2>/dev/null | grep -q "1" && green "ro.secure=1" || red "ro.secure is not 1"
total; getprop init.svc.ksud 2>/dev/null | grep -q "stopped" && green "init.svc.ksud=stopped" || red "init.svc.ksud not stopped"

# ---------- SELinux ----------

section "SELinux"

total; cat /sys/fs/selinux/enforce 2>/dev/null | grep -q "1" && green "SELinux enforcing" || red "SELinux not enforcing"

# ---------- Kallsyms ----------

section "Kallsyms"

total; cat /proc/kallsyms 2>/dev/null | grep -qi "ksu" && red "kallsyms shows ksu symbols" || green "kallsyms ksu symbols hidden"

echo ""
echo "============================"
echo "Results: $PASS / $TOTAL passed"
echo "============================"

if [ "$FAIL" -gt 0 ]; then
	echo ""
	echo "FAILED CHECKS:"
	echo "  Some checks failed. Make sure:"
	echo "  1. Module is loaded: lsmod | grep system_hardware_io"
	echo "  2. hide.conf has * (hides from all apps)"
	echo "  3. The check process has UID >= 10000"
	exit 1
fi

exit 0
