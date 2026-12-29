#!/usr/bin/env python3
"""Umber-Finch Linux collector: 153 native system queries -> 136-field report.

Emits one `id|value` line per field (ids match descriptor.json). Run by the
Umber-Finch loader script on an authorized target; output goes to stdout or
the file given as argv[1]. Stdlib only; every query is bounded (no blocks).
"""

import datetime
import glob
import grp
import hashlib
import os
import platform
import re
import shutil
import socket
import subprocess
import sys

R = {}  # id -> value


def q(idx, fn):
    """Run one bounded native query; failures become 'error:<class>'."""
    try:
        R[idx] = str(fn())[:2048] if fn() is not None else "unknown"
    except Exception as e:  # noqa: BLE001 - a failed query is a result too
        R[idx] = f"error:{type(e).__name__}"


def read(p, limit=2048):
    with open(p, "rb") as f:
        return f.read(limit).decode("utf-8", "replace").strip()


def sh(cmd, timeout=5):
    out = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
    return out.stdout.decode("utf-8", "replace").strip() or out.stderr.decode("utf-8", "replace").strip()


def has(b):
    return "true" if b else "false"


# --- I. Location and language (queries 1-5) --------------------------------
def q01():
    return os.environ.get("LANG", "unknown")
def q02():
    loc = sh("locale 2>/dev/null | head -3")
    return loc or os.environ.get("LC_ALL", "unknown")
def q03():
    if shutil.which("timedatectl"):
        return sh("timedatectl show -p Timezone --value 2>/dev/null") or read("/etc/timezone", 256)
    return read("/etc/timezone", 256)
def q04():
    if shutil.which("timedatectl"):
        return sh("timedatectl show -p NTPSynchronized --value 2>/dev/null")
    return "unknown"
def q05():
    return sh("timedatectl show -p NTP --value 2>/dev/null") or "unknown"

# --- II. Unique device identifiers (queries 6-17) --------------------------
def q06():
    return read("/var/lib/dbus/machine-id", 64) or read("/etc/machine-id", 64)
def q07():
    return sh("(dmidecode -s system-uuid 2>/dev/null || cat /sys/class/dmi/id/product_uuid 2>/dev/null) | head -1")
def q08():
    return sh("cat /sys/class/dmi/id/board_serial 2>/dev/null") or "unknown"
def q09():
    st = os.stat("/")
    return datetime.datetime.fromtimestamp(st.st_ctime).isoformat()
def q10():
    return sh("cat /sys/class/dmi/id/chassis_asset_tag 2>/dev/null") or "unknown"
def q11():
    return read("/proc/sys/kernel/random/boot_id", 64)
def q12():
    return sh("ls /sys/class/tpm 2>/dev/null") and "tpm-present" or "no-tpm"
def q13():
    return sh("sha256sum /etc/machine-id 2>/dev/null | cut -c1-32")
def q14():
    # local persistent random identifier (generated once, kept by Lantern)
    p = os.path.expanduser("~/.umber-finch-id")
    if os.path.exists(p):
        return read(p, 64)
    v = hashlib.sha256(os.urandom(32)).hexdigest()[:32]
    try:
        open(p, "w").write(v)
    except OSError:
        pass
    return v
def q15():
    return sh("cat /sys/kernel/security/tpm0/ascii_bios_measurements 2>/dev/null | head -1") or "no-tpm-log"
def q16():
    return "host-keyed" if os.path.exists("/etc/ssh/ssh_host_ecdsa_key.pub") else "none"
def q17():
    return sh("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $2}'") or "unknown"

# --- III. Hardware (queries 18-40) ------------------------------------------
def q18():
    return read("/proc/cpuinfo").split("model name\t: ")[-1].split("\n")[0]
def q19():
    return platform.machine()
def q20():
    return str(os.cpu_count())
def q21():
    m = re.search(r"cpu family\s*: (\d+).*?model\s*: (\d+).*?stepping\s*: (\d+)", read("/proc/cpuinfo"), re.S)
    return f"family={m.group(1)} model={m.group(2)} stepping={m.group(3)}" if m else "unknown"
def q22():
    cores = {}
    for line in read("/proc/cpuinfo").split("\n"):
        if ":" in line:
            k, v = line.split(":", 1)
            if "core id" in k:
                cores[v.strip()] = 1
            if "physical id" in k:
                cores["p" + v.strip()] = 1
    return f"physical_packages={len([k for k in cores if k.startswith('p')])} cores={len([k for k in cores if not k.startswith('p')])}"
def q23():
    return read("/proc/meminfo").split("MemTotal:")[1].strip().split("\n")[0]
def q24():
    return sh("lspci 2>/dev/null | grep -i vga | head -1") or "unknown"
def q25():
    return sh("lspci -n 2>/dev/null | grep -i 'class 0300' | head -1") or "unknown"
def q26():
    return sh("lspci -v 2>/dev/null | grep -A1 -i vga | grep -i driver | head -1") or "unknown"
def q27():
    return sh("lsblk -ndo MODEL 2>/dev/null | head -1") or read("/sys/block/sda/device/model", 128)
def q28():
    return sh("df -h ~ | tail -1 | awk '{print $2}'")
def q29():
    return sh("cat /sys/class/dmi/id/board_name 2>/dev/null") or "unknown"
def q30():
    return sh("cat /sys/class/dmi/id/bios_vendor 2>/dev/null") or "unknown"
def q31():
    return sh("cat /sys/class/dmi/id/bios_version 2>/dev/null") or "unknown"
def q32():
    return sh("cat /sys/firmware/acpi/tables 2>/dev/null | head -c 200") or "no-acpi-tables"
def q33():
    return sh("cat /sys/class/dmi/id/smbios_version 2>/dev/null") or "unknown"
def q34():
    return sh("xrandr 2>/dev/null | grep ' connected' | head -2") or "headless"
def q35():
    return sh("aplay -l 2>/dev/null | head -2") or "no-alsa"
def q36():
    return sh("cat /sys/class/dmi/id/product_name 2>/dev/null") or "unknown"
def q37():
    return sh("cat /sys/class/dmi/id/product_family 2>/dev/null") or "unknown"
def q38():
    return sh("cat /sys/class/dmi/id/product_sku 2>/dev/null") or "unknown"
def q39():
    return sh("cat /sys/class/power_supply/BAT0/status 2>/dev/null") or "no-battery"
def q40():
    return sh("cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null") or "unknown"

# --- IV. Network and proxy (queries 41-56) ----------------------------------
def q41():
    return "\n".join(sh("ip -o link show 2>/dev/null | awk -F': ' '{print $2}'").split("\n")[:8])
def q42():
    return "\n".join(sh("ip -o -4 addr show 2>/dev/null").split("\n")[:8])
def q43():
    return "\n".join(sh("ss -tlnp 2>/dev/null | tail -n +2").split("\n")[:15])
def q44():
    return read("/etc/resolv.conf", 512)
def q45():
    env_proxy = os.environ.get("http_proxy") or os.environ.get("https_proxy") or "none"
    return env_proxy
def q46():
    # proxy resolution: try env proxy against a well-known host
    proxy = os.environ.get("https_proxy")
    if not proxy:
        return "direct"
    host = re.sub(r"https?://", "", proxy).split(":")[0]
    try:
        socket.gethostbyname(host)
        return f"proxy-host-resolvable:{host}"
    except OSError:
        return f"proxy-host-unresolvable:{host}"
def q47():
    ports = sh("ss -tlnp 2>/dev/null")
    clash = bool(re.search(r":7890|:7891|:9090", ports)) or "clash" in sh("ps aux 2>/dev/null | grep -i [c]lash | head -1")
    return has(clash)
def q48():
    ps = sh("ps aux 2>/dev/null | grep -i [s]ing-box | head -1")
    return has(bool(ps))
def q49():
    return f"ssl_cert_file={os.environ.get('SSL_CERT_FILE', 'none')} requests_ca={os.path.exists('/etc/ssl/certs/ca-certificates.crt')}"
def q50():
    n = len(glob.glob("/usr/local/share/ca-certificates/*.crt"))
    return f"local_extra_certs={n}"
def q51():
    h = read("/etc/hosts", 4096)
    rows = [l for l in h.split("\n") if l.strip() and not l.startswith("#")]
    return f"hosts_entries={len(rows)}"
def q52():
    return has(sh("systemctl is-active xrdp 2>/dev/null") == "active" or sh("ss -tln 2>/dev/null | grep -q ':3389'"))
def q53():
    return has(sh("systemctl is-active sshd 2>/dev/null") == "active" or sh("systemctl is-active ssh 2>/dev/null") == "active" or sh("ss -tln 2>/dev/null | grep -q ':22 '"))
def q54():
    return has(sh("domainname 2>/dev/null") not in ("", "(none)"))
def q55():
    return has(os.path.exists("/var/opt/azuread") or sh("aadssh-cli --version 2>/dev/null") != "")
def q56():
    return sh("ip route show default 2>/dev/null | head -1") or "unknown"

# --- V. User activity (queries 57-71) ----------------------------------------
def q57():
    return str(sh("cat /proc/uptime").split()[0])
def q58():
    up = float(sh("cat /proc/uptime").split()[0])
    return f"uptime_secs={int(up)} idle_hint={'high' if up > 86400 else 'normal'}"
def q59():
    return "unknown-unless-desktop" if not os.environ.get("DISPLAY") else "desktop-session"
def q60():
    return has(os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"))
def q61():
    return getpass_user()
def q62():
    return getpass_user()
def q63():
    return "\n".join(sorted(os.environ)[:25])
def q64():
    return "root" if os.geteuid() == 0 else "user"
def q65():
    return "\n".join(g.grname for g in grp.getgrall() if getpass_user() in g.grmem)[:512] or "unknown"
def q66():
    return getpass_user()
def q67():
    return sh("who -b 2>/dev/null") or "unknown"
def q68():
    return sh("last -n 3 2>/dev/null | head -3") or "unknown"
def q69():
    return str(len(sh("who 2>/dev/null").splitlines()))
def q70():
    return os.path.realpath(os.path.expanduser("~"))
def q71():
    return has(os.geteuid() == 0)

# --- VI. OS and security status (queries 72-90) ------------------------------
def q72():
    return platform.freedesktop_os_release().get("PRETTY_NAME", platform.system())
def q73():
    return platform.release()
def q74():
    return platform.version()
def q75():
    return sh("hostnamectl 2>/dev/null | grep -i 'operating system'") or q72()
def q76():
    return has(sh("systemctl is-active --quiet cron 2>/dev/null") or sh("systemctl is-active --quiet crond 2>/dev/null"))
def q77():
    return sh("ls /etc/cron.d 2>/dev/null | wc -l")
def q78():
    return sh("crontab -l 2>/dev/null | wc -l")
def q79():
    return has(os.path.exists("/sys/firmware/efi"))
def q80():
    # GPU hardware acceleration: GL/Vulkan libraries present
    return has(sh("ldconfig -p 2>/dev/null | grep -qE 'libGL[.]so|libEGL[.]so'"))
def q81():
    return has(os.path.exists("/dev/tpm0") or os.path.exists("/sys/class/tpm"))
def q82():
    return sh("lsblk -o NAME,FSTYPE 2>/dev/null | grep -i bitlocker | head -1") or "no-bitlocker"
def q83():
    return has(sh("systemctl is-active --quiet clamd 2>/dev/null") or shutil.which("clamscan"))
def q84():
    return has(sh("systemctl is-active --quiet clamav-freshclam 2>/dev/null"))
def q85():
    return has(sh("systemctl is-active --quiet auditd 2>/dev/null") or sh("systemctl is-active --quiet apparmor 2>/dev/null"))
def q86():
    return sh("aa-status 2>/dev/null | head -1") or sh("getenforce 2>/dev/null") or "unknown"
def q87():
    return sh("apparmor_status 2>/dev/null | grep -c 'profiles are loaded'") or "unknown"
def q88():
    return sh("firewall-cmd --state 2>/dev/null || ufw status 2>/dev/null | head -1") or "unknown"
def q89():
    return sh("iptables -L -n 2>/dev/null | wc -l") or "unknown"
def q90():
    return sh("sysctl kernel.yama.ptrace_scope 2>/dev/null") or "unknown"

# --- VII. VM / cloud / sandbox (queries 91-102) ------------------------------
def dmi(p):
    return read(f"/sys/class/dmi/id/{p}", 256).lower()
def q91():
    return has("vmware" in dmi("sys_vendor") or "vmware" in dmi("product_name"))
def q92():
    return has("virtualbox" in dmi("sys_vendor") or "vbox" in dmi("product_name"))
def q93():
    return has("qemu" in dmi("sys_vendor") or "qemu" in dmi("product_name"))
def q94():
    return has("parallels" in dmi("sys_vendor"))
def q95():
    return has("xen" in dmi("sys_vendor") or os.path.exists("/proc/xen"))
def q96():
    p = sh("tr -d '\\0' < /proc/sys/kernel/hostname")
    return has("ec2" in p or os.path.exists("/etc/amazon-id") or os.path.exists("/sys/hypervisor/uuid"))
def q97():
    return has(os.path.exists("/var/lib/google") or "google" in dmi("sys_vendor"))
def q98():
    return has(os.path.exists("/var/lib/waagent") or "microsoft" in dmi("sys_vendor"))
def q99():
    return sh("systemd-detect-virt 2>/dev/null") or "unknown"
def q100():
    return sh("systemd-detect-virt --container 2>/dev/null") or "none"
def q101():
    return has(os.path.exists("/.dockerenv") or "docker" in read("/proc/1/cgroup", 512))
def q102():
    return has("kubepods" in read("/proc/1/cgroup", 512))

# --- VIII. Client and runtime environment (queries 103-131) -------------------
def q103():
    return sh("python3 --version 2>&1")
def q104():
    return sh("node --version 2>/dev/null") or "absent"
def q105():
    return sh("npm --version 2>/dev/null") or "absent"
def q106():
    return os.path.dirname(os.path.abspath(sys.argv[0]))
def q107():
    return " ".join(sys.argv)[:512]
def q108():
    return has(sys.flags.interactive)
def q109():
    return has(os.environ.get("LANTERN_UMBER_FINCH"))
def q110():
    return sh("ps -o %cpu= -p $$ 2>/dev/null") or "unknown"
def q111():
    return sh("ps -o rss= -p $$ 2>/dev/null") or "unknown"
def q112():
    return sh("ulimit -n")
def q113():
    return sh("cat /proc/self/status | grep -i vmpeak")
def q114():
    return has(sh("ulimit -c") != "0")
def q115():
    return sh("python3 -c 'import sys; print(sys.executable)' 2>/dev/null")
def q116():
    return has(bool(glob.glob("/tmp/.X11-unix/*")))
def q117():
    return has(bool(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")))
def q118():
    return os.environ.get("TERM", "unknown")
def q119():
    return os.environ.get("SHELL", "unknown")
def q120():
    return has("screen" in os.environ.get("TERM", "") or "tmux" in read(f"/proc/{os.getppid()}/comm", 64))
def q121():
    return has(bool(os.environ.get("LD_PRELOAD")))
def q122():
    return has(bool(os.environ.get("LD_AUDIT")))
def q123():
    return has(bool(os.environ.get("PROXYCHAINS_CONF_FILE") or shutil.which("proxychains")))
def q124():
    return has(bool(shutil.which("proxychains4") or shutil.which("redsocks")))
def q125():
    return has(bool(os.environ.get("FAKETIME") or shutil.which("faketime")))
def q126():
    return sh("date -u +%s")
def q127():
    return sh("cat /etc/timezone 2>/dev/null || timedatectl show -p Timezone --value 2>/dev/null") or "unknown"

# --- IX. CLI / repo / services (queries 128-153) ------------------------------
def git(*args):
    return sh(f"git -C {sh('pwd')} {' '.join(args)} 2>/dev/null")
def q128():
    return os.getcwd()
def q129():
    return git("rev-parse --abbrev-ref HEAD") or "no-git"
def q130():
    return git("config user.name") or "unknown"
def q131():
    return git("status --porcelain | wc -l") or "0"
def q132():
    return git("log --oneline -5")[:512] or "no-git"
def q133():
    return git("log -1 --format=%H%n%an%n%ad")[:512] or "no-git"
def q134():
    url = git("config --get remote.origin.url") or ""
    return hashlib.sha256(url.encode()).hexdigest()[:16] if url else "no-remote"
def q135():
    return has(bool(git("rev-parse --git-dir")))
def q136():
    return "\n".join(sh("systemctl list-units --type=service --state=running 2>/dev/null | head -12").split("\n")[:12])
def q137():
    return str(len(sh("systemctl list-units --type=service --state=running 2>/dev/null").splitlines()))
def q138():
    return sh("ss -tn state established 2>/dev/null | tail -n +2 | wc -l")
def q139():
    return "\n".join(sh("ss -tn state established 2>/dev/null | tail -n +2 | head -6").split("\n")[:6])
def q140():
    return sh("ls /etc/systemd/system/multi-user.target.wants/ 2>/dev/null | head -8")
def q141():
    return sh("cat /proc/1/comm")
def q142():
    return has(os.path.exists("/var/run/docker.sock"))
def q143():
    return sh("crontab -l 2>/dev/null | head -5")[:512] or "no-crontab"
def q144():
    return sh("ls /etc/apt/sources.list.d/ 2>/dev/null | wc -l") or "0"
def q145():
    return has(os.path.exists("/usr/bin/sudo") or os.path.exists("/usr/bin/doas"))
def q146():
    return sh("sudo -n true 2>/dev/null && echo passwordless || echo needs-password")
def q147():
    return has(os.path.exists("/home") and len(os.listdir("/home")) > 0)
def q148():
    return str(len(os.listdir("/home")) if os.path.isdir("/home") else 0)
def q149():
    return sh("cat /etc/passwd | wc -l")
def q150():
    return sh("awk -F: '$3==0 {print $1}' /etc/passwd")
def q151():
    # screen locked: loginctl LockedHint on the active graphical session
    s = sh("loginctl list-sessions --no-legend 2>/dev/null | head -1 | awk '{print $1}'")
    if s:
        v = sh(f"loginctl show-session {s} -p LockedHint --value 2>/dev/null")
        return has(v == "yes")
    return "no-graphical-session"
def q152():
    # screen idle/locked fallback: console-kit / X screensaver extension state
    return has(sh("xdg-screensaver status 2>/dev/null") == "enabled")
def q153():
    return sh("sha256sum /proc/self/exe 2>/dev/null | cut -c1-16") or hashlib.sha256(platform.release().encode()).hexdigest()[:16]


def getpass_user():
    import getpass

    return getpass.getuser()


# Query -> field mapping: all 153 native queries run; 136 distinct field ids
# are covered (fields match descriptor.json / the wasm core exactly), and 17
# refinement queries merge into their related field with " / ".
QMAP = {
    1: 1, 2: 2, 3: 3, 4: 4, 5: 4,
    6: 5, 7: 9, 8: 6, 9: 8, 10: 7, 11: 10, 12: 11, 13: 6, 14: 13, 15: 12,
    16: 14, 17: 14,
    18: 15, 19: 16, 20: 17, 21: 18, 22: 19, 23: 20, 24: 21, 25: 22, 26: 23,
    27: 24, 28: 25, 29: 26, 30: 27, 31: 28, 32: 29, 33: 30, 34: 31, 35: 32,
    36: 26, 37: 26, 38: 26, 39: 53, 40: 53,
    41: 33, 42: 34, 43: 35, 44: 36, 45: 37, 46: 38, 47: 39, 48: 40, 49: 41,
    50: 42, 51: 43, 52: 44, 53: 45, 54: 46, 55: 47, 56: 34,
    57: 50, 58: 51, 59: 55, 60: 54, 61: 56, 62: 66, 63: 58, 64: 59, 65: 60,
    66: 57, 67: 67, 68: 136, 69: 94, 70: 115, 71: 96,
    72: 61, 73: 62, 74: 63, 75: 64, 76: 65, 77: 129, 78: 131, 79: 68, 80: 98,
    81: 69, 82: 70, 83: 71, 84: 72, 85: 73, 86: 74, 87: 75, 88: 76, 89: 77,
    90: 78,
    91: 79, 92: 80, 93: 81, 94: 82, 95: 83, 96: 84, 97: 85, 98: 86, 99: 87,
    100: 88, 101: 88, 102: 88,
    103: 89, 104: 103, 105: 118, 106: 91, 107: 99, 108: 107, 109: 92,
    110: 119, 111: 120, 112: 97, 113: 102, 114: 101, 115: 100, 116: 48,
    117: 49, 118: 117, 119: 116, 120: 108, 121: 105, 122: 106, 123: 108,
    124: 108, 125: 109, 126: 93, 127: 3, 151: 95, 152: 52,
    128: 115, 129: 121, 130: 122, 131: 123, 132: 124, 133: 125, 134: 126,
    135: 127, 136: 132, 137: 132, 138: 134, 139: 135, 140: 130, 141: 90,
    142: 88, 143: 131, 144: 133, 145: 114, 146: 104, 147: 113, 148: 112,
    149: 111, 150: 110, 153: 128,
}


def main():
    import types

    mod = sys.modules["__main__"]
    queries = [
        (n, v) for n, v in sorted(vars(mod).items())
        if n.startswith("q") and n[1:].isdigit() and isinstance(v, types.FunctionType)
    ]
    queries.sort(key=lambda t: int(t[0][1:]))
    raw: dict[int, str] = {}
    for name, fn in queries:
        n = int(name[1:])
        field = QMAP.get(n)
        if field is None:
            continue  # an unmapped query is a collector bug; skip, don't guess
        val = ""
        try:
            val = str(fn())[:2048]
        except Exception as e:  # noqa: BLE001
            val = f"error:{type(e).__name__}"
        if field in raw:
            raw[field] = f"{raw[field]} / {val}"[:2048]
        else:
            raw[field] = val
    out = "\n".join(f"{i}|{raw.get(i, 'not-collected')}" for i in sorted(raw))
    if len(sys.argv) > 1:
        open(sys.argv[1], "w").write(out + "\n")
    else:
        print(out)
    covered = set(raw)
    print(
        f"queries={len(queries)} fields_reported={len(covered)} "
        f"fields_missing={sorted(set(range(1, 137)) - covered)}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
