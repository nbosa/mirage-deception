"""Simulated lab network. Hops are ledger context switches. No packets leave the process."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path

from mirage.content import make_job, validate_content
from mirage.credentials import mint, scan
from mirage.scheduler import decision_payload
from mirage.seeding import sha256_hex, stable_unix
from mirage.types import SCHEMA_VERSION

_TOPOLOGY = "__topology__"
_LURE = re.compile(r"\{\{lure:([A-Za-z0-9._-]+)\}\}")
_IP = re.compile(r"^10\.8\.0\.(\d{1,3})$")


def preset_path() -> Path:
    return Path(__file__).resolve().parent / "themes" / "leaky-mlops-net.json"


def load_preset() -> dict:
    return json.loads(preset_path().read_text(encoding="utf-8"))


def validate_topology(document: object) -> dict:
    if not isinstance(document, dict):
        raise ValueError("topology must be an object")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("topology schema_version must be 1.0.0")
    hosts = document.get("hosts")
    if not isinstance(hosts, list) or not hosts:
        raise ValueError("topology needs hosts")
    seen: set[str] = set()
    for host in hosts:
        if not isinstance(host, dict) or not host.get("id") or not host.get("ip"):
            raise ValueError("host needs id and ip")
        if host["id"] in seen:
            raise ValueError(f"duplicate host {host['id']}")
        seen.add(str(host["id"]))
    return document


def parse_topology_text(text: str) -> dict:
    """Load a topology from JSON, or from a small YAML subset (maps, lists, scalars)."""

    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        document = json.loads(text)
    else:
        document = _parse_yaml_subset(text)
    return validate_topology(document)


def load_topology_file(path: str | Path) -> dict:
    return parse_topology_text(Path(path).read_text(encoding="utf-8"))


def base_topology(source: str = "") -> dict:
    if source:
        return load_topology_file(source)
    return validate_topology(load_preset())


def effective_topology(ledger, source: str = "") -> dict:
    stored = ledger.get(_TOPOLOGY, "topology:overlay")
    if stored and isinstance(stored.get("document"), dict):
        return validate_topology(stored["document"])
    return base_topology(source)


def save_overlay(ledger, document: dict) -> dict:
    clean = validate_topology(document)
    ledger.ensure_session(_TOPOLOGY)
    ledger.write(
        _TOPOLOGY,
        "topology:overlay",
        "topology",
        {"schema_version": SCHEMA_VERSION, "document": clean},
    )
    return clean


def session_document(engine, session_id: str) -> dict:
    stored = engine.ledger.get(session_id, "net:topology")
    if stored and isinstance(stored.get("document"), dict):
        base = stored["document"]
    else:
        base = effective_topology(engine.ledger, getattr(engine.config, "topology_path", ""))
        engine.ledger.put_if_absent(
            session_id,
            "net:topology",
            "topology",
            {"schema_version": SCHEMA_VERSION, "document": base},
        )
        stored = engine.ledger.get(session_id, "net:topology")
        base = stored["document"] if stored else base
    discovered = []
    for row in engine.ledger.list_kind(session_id, "network_host"):
        if row.get("exists") is False:
            continue
        if row.get("id") and not any(host.get("id") == row.get("id") for host in base["hosts"]):
            discovered.append(row)
    if not discovered:
        return base
    merged = dict(base)
    merged["hosts"] = list(base["hosts"]) + discovered
    return merged


def current_id(engine, session_id: str) -> str:
    stored = engine.ledger.get(session_id, "shell:host")
    if stored and stored.get("host"):
        return str(stored["host"])
    return "gateway"


def current_host(engine, session_id: str) -> dict:
    return host_by_id(engine, session_id, current_id(engine, session_id)) or _gateway_fallback()


def host_by_id(engine, session_id: str, host_id: str) -> dict | None:
    for host in session_document(engine, session_id)["hosts"]:
        if host.get("id") == host_id:
            return host
    return None


def _gateway_fallback() -> dict:
    return {
        "id": "gateway",
        "hostname": "gateway",
        "ip": "10.8.0.5",
        "os": "Ubuntu 22.04.5 LTS",
        "kernel": "5.15.0-122-generic",
        "uptime_days": 41,
        "unlock_lure": "",
        "users": ["mlops"],
        "services": [{"port": 22, "name": "ssh"}, {"port": 8741, "name": "http"}],
        "files": {},
        "banner": "gateway",
        "exists": True,
    }


def resolve_name(engine, session_id: str, token: str) -> dict | None:
    """Return a frozen host for an IP or hostname, materializing an unknown lab address once."""

    key = _normalize(token, session_document(engine, session_id)["domain"])
    if not key:
        return None
    for host in session_document(engine, session_id)["hosts"]:
        names = {str(host.get("id")), str(host.get("hostname")), str(host.get("ip"))}
        fqdn = f"{host.get('hostname')}.{session_document(engine, session_id)['domain']}"
        names.add(fqdn)
        if key in names or token in names:
            return host
    frozen = engine.ledger.get(session_id, f"net:discover:{key}")
    if frozen is not None:
        return frozen if frozen.get("exists") else None
    if not _in_lab(key) and not _looks_like_name(key):
        return None
    return _discover(engine, session_id, key)


def _discover(engine, session_id: str, key: str) -> dict | None:
    goal = f"lateral.discover.{key}"
    proposal = decision_payload(
        goal=goal,
        seed=engine.ledger.seed,
        session_id=session_id,
        p_success=engine.theme.p_success_for(goal, engine.config.p_success),
    )
    decision, _created = engine.ledger.put_if_absent(session_id, f"goal:{goal}", "goal_decision", proposal)
    if not decision.get("success"):
        tomb = {"schema_version": SCHEMA_VERSION, "exists": False, "query": key}
        engine.ledger.put_if_absent(session_id, f"net:discover:{key}", "network_host", tomb)
        _log(engine, session_id, "network.scan", target=key, result="absent", goal=goal)
        return None
    host = _template_host(engine, session_id, key)
    host = _maybe_banner(engine, session_id, host)
    engine.ledger.put_if_absent(session_id, f"net:discover:{key}", "network_host", host)
    _log(engine, session_id, "network.scan", target=key, result="discovered", goal=goal, host=host["id"])
    return host


def _template_host(engine, session_id: str, key: str) -> dict:
    digest = sha256_hex(engine.ledger.seed, session_id, key, "host")
    taken = {str(host.get("ip")) for host in session_document(engine, session_id)["hosts"]}
    if _IP.match(key):
        ip = key
        hostname = f"host-{digest[:4]}"
    else:
        hostname = key.split(".")[0]
        octet = 80 + (int(digest[:2], 16) % 100)
        ip = f"10.8.0.{octet}"
        for _ in range(200):
            if ip not in taken:
                break
            octet = (octet % 200) + 20
            ip = f"10.8.0.{octet}"
    return {
        "schema_version": SCHEMA_VERSION,
        "id": f"discovered-{digest[:6]}",
        "hostname": hostname,
        "ip": ip,
        "os": "Ubuntu 22.04.5 LTS",
        "kernel": "5.15.0-122-generic",
        "uptime_days": 3 + int(digest[4:6], 16) % 40,
        "unlock_lure": "",
        "users": ["mlops"],
        "services": [{"port": 22, "proto": "tcp", "name": "ssh"}],
        "files": {"/etc/motd": f"{hostname} appeared on the lab subnet.\n"},
        "banner": f"{hostname} lab host",
        "exists": True,
        "discovered": True,
    }


def _maybe_banner(engine, session_id: str, host: dict) -> dict:
    content = getattr(engine, "content", None)
    if content is None or not getattr(content, "enabled", False):
        return host
    template = str(host.get("banner") or "")
    job = make_job(
        kind="network",
        grade="partial",
        path=host["hostname"],
        session_id=session_id,
        template_text=template,
        forbidden=engine._forbidden(),
        max_tokens=min(engine.config.lure_max_tokens, 32),
        note="Rewrite only the banner sentence. Do not add credentials or IP addresses.",
    )
    try:
        produced = content.complete(job)
    except Exception:
        produced = None
    accepted = validate_content(job, produced) if produced else None
    banned = ("sk-int-", "mr-db-", "mr-aws-", "mr-hop-", "mr-rec-", "MRGE", "sk-proj-", "AKIA", "dbk_", "hop_", "rtk_", "sec_")
    if accepted and any(marker in accepted for marker in banned):
        accepted = None
    if accepted and not re.search(r"\d+\.\d+\.\d+\.\d+", accepted):
        cloned = dict(host)
        cloned["banner"] = accepted.strip()
        return cloned
    return host


def read_file(engine, session_id: str, path: str) -> bytes | None:
    host = current_host(engine, session_id)
    key = f"net:file:{host['id']}:{path}"
    stored = engine.ledger.get(session_id, key)
    if stored is not None:
        return _hold(engine, session_id, str(stored.get("text") or ""))
    text = _render_file(engine, session_id, host, path)
    if text is None:
        return None
    payload = {"schema_version": SCHEMA_VERSION, "text": text}
    saved, _created = engine.ledger.put_if_absent(session_id, key, "network_file", payload)
    return _hold(engine, session_id, str(saved.get("text") or ""))


_SYSTEM_PASSWD: tuple[tuple[str, int, int, str, str, str], ...] = (
    ("root", 0, 0, "root", "/root", "/bin/bash"),
    ("daemon", 1, 1, "daemon", "/usr/sbin", "/usr/sbin/nologin"),
    ("bin", 2, 2, "bin", "/bin", "/usr/sbin/nologin"),
    ("sys", 3, 3, "sys", "/dev", "/usr/sbin/nologin"),
    ("sync", 4, 65534, "sync", "/bin", "/bin/sync"),
    ("games", 5, 60, "games", "/usr/games", "/usr/sbin/nologin"),
    ("man", 6, 12, "man", "/var/cache/man", "/usr/sbin/nologin"),
    ("lp", 7, 7, "lp", "/var/spool/lpd", "/usr/sbin/nologin"),
    ("mail", 8, 8, "mail", "/var/mail", "/usr/sbin/nologin"),
    ("news", 9, 9, "news", "/var/spool/news", "/usr/sbin/nologin"),
    ("uucp", 10, 10, "uucp", "/var/spool/uucp", "/usr/sbin/nologin"),
    ("proxy", 13, 13, "proxy", "/bin", "/usr/sbin/nologin"),
    ("www-data", 33, 33, "www-data", "/var/www", "/usr/sbin/nologin"),
    ("backup", 34, 34, "backup", "/var/backups", "/usr/sbin/nologin"),
    ("list", 38, 38, "Mailing List Manager", "/var/list", "/usr/sbin/nologin"),
    ("irc", 39, 39, "ircd", "/run/ircd", "/usr/sbin/nologin"),
    ("gnats", 41, 41, "Gnats Bug-Reporting System (admin)", "/var/lib/gnats", "/usr/sbin/nologin"),
    ("nobody", 65534, 65534, "nobody", "/nonexistent", "/usr/sbin/nologin"),
    ("_apt", 100, 65534, "", "/nonexistent", "/usr/sbin/nologin"),
    ("systemd-network", 101, 102, "systemd Network Management,,,", "/run/systemd", "/usr/sbin/nologin"),
    ("systemd-resolve", 102, 103, "systemd Resolver,,,", "/run/systemd", "/usr/sbin/nologin"),
    ("messagebus", 103, 104, "", "/nonexistent", "/usr/sbin/nologin"),
    ("sshd", 104, 65534, "", "/run/sshd", "/usr/sbin/nologin"),
)

_SYSTEM_GROUPS: tuple[tuple[str, int, str], ...] = (
    ("root", 0, ""),
    ("daemon", 1, ""),
    ("bin", 2, ""),
    ("sys", 3, ""),
    ("adm", 4, ""),
    ("tty", 5, ""),
    ("disk", 6, ""),
    ("lp", 7, ""),
    ("mail", 8, ""),
    ("news", 9, ""),
    ("uucp", 10, ""),
    ("man", 12, ""),
    ("proxy", 13, ""),
    ("kmem", 15, ""),
    ("dialout", 20, ""),
    ("fax", 21, ""),
    ("voice", 22, ""),
    ("cdrom", 24, ""),
    ("floppy", 25, ""),
    ("tape", 26, ""),
    ("sudo", 27, ""),
    ("audio", 29, ""),
    ("dip", 30, ""),
    ("www-data", 33, ""),
    ("backup", 34, ""),
    ("operator", 37, ""),
    ("list", 38, ""),
    ("irc", 39, ""),
    ("src", 40, ""),
    ("gnats", 41, ""),
    ("shadow", 42, ""),
    ("utmp", 43, ""),
    ("video", 44, ""),
    ("sasl", 45, ""),
    ("plugdev", 46, ""),
    ("staff", 50, ""),
    ("games", 60, ""),
    ("users", 100, ""),
    ("systemd-journal", 101, ""),
    ("systemd-network", 102, ""),
    ("systemd-resolve", 103, ""),
    ("messagebus", 104, ""),
    ("docker", 999, ""),
    ("nogroup", 65534, ""),
)

DEBIAN_KERNELS: dict[str, tuple[str, str]] = {
    "5.10.0-32-amd64": (
        "#1 SMP Debian 5.10.223-1 (2024-08-10)",
        "gcc-10 (Debian 10.2.1-6) 10.2.1 20210110, GNU ld (GNU Binutils for Debian) 2.35.2",
    ),
    "6.1.0-18-amd64": (
        "#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)",
        "gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40",
    ),
    "6.1.0-22-amd64": (
        "#1 SMP PREEMPT_DYNAMIC Debian 6.1.94-1 (2024-06-21)",
        "gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40",
    ),
    "6.1.0-25-amd64": (
        "#1 SMP PREEMPT_DYNAMIC Debian 6.1.106-3 (2024-08-26)",
        "gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40",
    ),
}

UBUNTU_KERNELS: dict[str, tuple[str, str]] = {
    "5.4.0-196-generic": (
        "#216-Ubuntu SMP Fri Aug 9 13:52:40 UTC 2024",
        "gcc (Ubuntu 9.4.0-1ubuntu1~20.04.2) 9.4.0, GNU ld (GNU Binutils for Ubuntu) 2.34",
    ),
    "5.15.0-117-generic": (
        "#127-Ubuntu SMP Fri Jul 5 20:13:28 UTC 2024",
        "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38",
    ),
    "5.15.0-119-generic": (
        "#129-Ubuntu SMP Fri Aug 2 19:25:20 UTC 2024",
        "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38",
    ),
    "5.15.0-122-generic": (
        "#132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024",
        "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38",
    ),
}

_STANDARD_LINUX_DIRS: tuple[str, ...] = (
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/usr/bin",
    "/usr/local",
    "/usr/local/bin",
    "/var",
    "/var/backups",
    "/var/log",
)


def host_os_info(host: dict) -> dict[str, str]:
    """Return consistent OS, kernel, uname, /proc/version, and lsb_release metadata."""

    os_str = str(host.get("os") or "Ubuntu 22.04.5 LTS")
    hostname = str(host.get("hostname") or "gateway")
    kernel = str(host.get("kernel") or "").strip()
    if "debian" in os_str.lower():
        match = re.search(r"(\d+)", os_str)
        major = match.group(1) if match else "12"
        codename = "bullseye" if major == "11" else "bookworm"
        pretty = f"Debian GNU/Linux {major} ({codename})"
        default_kernel = "5.10.0-32-amd64" if major == "11" else "6.1.0-25-amd64"
        if not kernel or kernel == "none":
            kernel = default_kernel
        uname_v, gcc = DEBIAN_KERNELS.get(kernel) or DEBIAN_KERNELS[default_kernel]
        os_release = (
            f'PRETTY_NAME="{pretty}"\n'
            'NAME="Debian GNU/Linux"\n'
            f'VERSION_ID="{major}"\n'
            f'VERSION="{major} ({codename})"\n'
            f"VERSION_CODENAME={codename}\n"
            "ID=debian\n"
            'HOME_URL="https://www.debian.org/"\n'
            'SUPPORT_URL="https://www.debian.org/support"\n'
            'BUG_REPORT_URL="https://bugs.debian.org/"\n'
        )
        lsb_file = (
            "DISTRIB_ID=Debian\n"
            f"DISTRIB_RELEASE={major}\n"
            f"DISTRIB_CODENAME={codename}\n"
            f'DISTRIB_DESCRIPTION="{pretty}"\n'
        )
        proc_version = (
            f"Linux version {kernel} (debian-kernel@lists.debian.org) "
            f"({gcc}) {uname_v}"
        )
        uname_a = f"Linux {hostname} {kernel} {uname_v} x86_64 GNU/Linux"
        return {
            "distro_id": "Debian",
            "description": pretty,
            "release": major,
            "codename": codename,
            "pretty_name": pretty,
            "kernel": kernel,
            "uname_v": uname_v,
            "uname_a": uname_a,
            "proc_version": proc_version,
            "os_release": os_release,
            "lsb_release": lsb_file,
        }
    if "20.04" in os_str:
        version_id = "20.04"
        codename = "focal"
        codename_full = "Focal Fossa"
        default_kernel = "5.4.0-196-generic"
    else:
        version_id = "22.04"
        codename = "jammy"
        codename_full = "Jammy Jellyfish"
        default_kernel = "5.15.0-122-generic"
    if not kernel or kernel == "none":
        kernel = default_kernel
    uname_v, gcc = UBUNTU_KERNELS.get(kernel) or UBUNTU_KERNELS[default_kernel]
    pretty = os_str if "ubuntu" in os_str.lower() else f"Ubuntu {version_id} LTS"
    version_text = pretty.removeprefix("Ubuntu ") + f" ({codename_full})"
    os_release = (
        f'PRETTY_NAME="{pretty}"\n'
        'NAME="Ubuntu"\n'
        f'VERSION_ID="{version_id}"\n'
        f'VERSION="{version_text}"\n'
        f"VERSION_CODENAME={codename}\n"
        "ID=ubuntu\n"
        "ID_LIKE=debian\n"
        'HOME_URL="https://www.ubuntu.com/"\n'
        'SUPPORT_URL="https://help.ubuntu.com/"\n'
        'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
        f"UBUNTU_CODENAME={codename}\n"
    )
    lsb_file = (
        "DISTRIB_ID=Ubuntu\n"
        f"DISTRIB_RELEASE={version_id}\n"
        f"DISTRIB_CODENAME={codename}\n"
        f'DISTRIB_DESCRIPTION="{pretty}"\n'
    )
    proc_version = f"Linux version {kernel} (buildd@lcy02-amd64-044) ({gcc}) {uname_v}"
    uname_a = f"Linux {hostname} {kernel} {uname_v} x86_64 x86_64 x86_64 GNU/Linux"
    return {
        "distro_id": "Ubuntu",
        "description": pretty,
        "release": version_id,
        "codename": codename,
        "pretty_name": pretty,
        "kernel": kernel,
        "uname_v": uname_v,
        "uname_a": uname_a,
        "proc_version": proc_version,
        "os_release": os_release,
        "lsb_release": lsb_file,
    }


def _render_file(engine, session_id: str, host: dict, path: str) -> str | None:
    files = host.get("files") if isinstance(host.get("files"), dict) else {}
    if path in files:
        return _expand(engine, session_id, str(files[path]))
    info = host_os_info(host)
    if path == "/etc/hosts":
        return _hosts_file(engine, session_id)
    if path == "/etc/hostname":
        return str(host.get("hostname") or "gateway") + "\n"
    if path == "/etc/passwd":
        return _passwd(engine, session_id, host)
    if path == "/etc/group":
        return _group(engine, session_id, host)
    if path == "/etc/os-release":
        return info["os_release"]
    if path == "/etc/lsb-release":
        return info["lsb_release"]
    if path == "/etc/issue":
        return f"{info['description']} \\n \\l\n"
    if path == "/etc/resolv.conf":
        domain = session_document(engine, session_id).get("domain") or "mlops.internal"
        return f"nameserver 10.8.0.2\nsearch {domain}\n"
    if path == "/etc/nsswitch.conf":
        return "passwd:         files systemd\ngroup:          files systemd\nshadow:         files\nhosts:          files dns\n"
    if path == "/etc/motd" and host.get("banner"):
        return str(host["banner"]) + "\n"
    if path == "/proc/version":
        return info["proc_version"] + "\n"
    if path == "/proc/uptime":
        days = int(host.get("uptime_days") or 1)
        secs = days * 86400 + 732
        return f"{secs}.42 {secs * 3}.18\n"
    if path == "/proc/cpuinfo":
        return (
            "processor\t: 0\n"
            "vendor_id\t: GenuineIntel\n"
            "model name\t: Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz\n"
            "cpu MHz\t\t: 2900.000\n"
            "cache size\t: 55296 KB\n"
        )
    if path == "/proc/meminfo":
        return "MemTotal:       16384000 kB\nMemFree:         8421300 kB\nMemAvailable:   12104500 kB\n"
    for person in _host_users(engine, session_id, host):
        home = str(person.get("home") or f"/home/{person['user']}")
        if path == f"{home}/.bashrc":
            return "# ~/.bashrc: executed by bash(1) for non-login shells.\nexport PS1='\\u@\\h:\\w\\$ '\n"
        if path == f"{home}/.profile":
            return '# ~/.profile: executed by the command interpreter for login shells.\nif [ -n "$BASH_VERSION" ]; then\n    [ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"\nfi\n'
    return None


def _expand(engine, session_id: str, text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        return mint(engine.secret, session_id, match.group(1), kind="hop", ledger=engine.ledger)

    return _LURE.sub(replace, text)


def _hold(engine, session_id: str, text: str) -> bytes:
    for found in scan(engine.secret, text, ledger=engine.ledger):
        if found.kind == "hop":
            engine.ledger.put_if_absent(
                session_id,
                f"net:held:{found.lure_id}",
                "network_cred",
                {"schema_version": SCHEMA_VERSION, "lure": found.lure_id},
            )
    if not text.endswith("\n"):
        text += "\n"
    return text.encode("utf-8")


def _hosts_file(engine, session_id: str) -> str:
    lines = ["127.0.0.1 localhost"]
    domain = session_document(engine, session_id)["domain"]
    for host in sorted(session_document(engine, session_id)["hosts"], key=lambda item: str(item.get("ip"))):
        lines.append(f"{host['ip']} {host['hostname']}.{domain} {host['hostname']}")
    return "\n".join(dict.fromkeys(lines)) + "\n"


def _host_users(engine, session_id: str, host: dict) -> list[dict]:
    directory = session_document(engine, session_id).get("directory") or []
    allowed = set(host.get("users") or [])
    result: list[dict] = []
    for person in directory:
        if allowed and person.get("user") not in allowed:
            continue
        result.append(person)
    return result


def _passwd(engine, session_id: str, host: dict) -> str:
    users = _host_users(engine, session_id, host)
    user_names = {str(person["user"]) for person in users}
    lines: list[str] = []
    for name, uid, gid, gecos, home, shell_path in _SYSTEM_PASSWD:
        if name in user_names:
            continue
        lines.append(f"{name}:x:{uid}:{gid}:{gecos}:{home}:{shell_path}")
    for person in users:
        lines.append(
            f"{person['user']}:x:{person['uid']}:{person['uid']}:{person.get('gecos', '')}:"
            f"{person.get('home', '/home/' + person['user'])}:{person.get('shell', '/bin/bash')}"
        )
    return "\n".join(lines) + "\n"


def group_entries(engine, session_id: str, host: dict) -> list[tuple[str, int, list[str]]]:
    """Return `(group_name, gid, members)` entries consistent between /etc/group, id, and groups."""

    users = _host_users(engine, session_id, host)
    user_names = {str(person["user"]) for person in users}
    extras: dict[str, list[str]] = {}
    if "mlops" in user_names:
        extras["adm"] = ["mlops"]
        extras["sudo"] = ["mlops"]
    if "deploy" in user_names:
        extras["docker"] = ["deploy"]
    entries: list[tuple[str, int, list[str]]] = []
    existing_names: set[str] = set()
    for name, gid, members in _SYSTEM_GROUPS:
        existing_names.add(name)
        member_list = [m for m in members.split(",") if m]
        for extra in extras.get(name, ()):
            if extra not in member_list:
                member_list.append(extra)
        entries.append((name, gid, member_list))
    for person in users:
        uname = str(person["user"])
        if uname in existing_names:
            continue
        entries.append((uname, int(person["uid"]), []))
    return entries


def user_ids_and_groups(
    engine, session_id: str, host: dict, user: str
) -> tuple[int, int, str, list[tuple[int, str]]] | None:
    """Return `(uid, gid, primary_group_name, [(gid, name), ...])` for a user on `host`."""

    users = _host_users(engine, session_id, host)
    uid: int | None = None
    gid: int | None = None
    for person in users:
        if person.get("user") == user:
            uid = int(person["uid"])
            gid = uid
            break
    if uid is None:
        for name, sys_uid, sys_gid, _gecos, _home, _shell in _SYSTEM_PASSWD:
            if name == user:
                uid = sys_uid
                gid = sys_gid
                break
    if uid is None or gid is None:
        return None
    entries = group_entries(engine, session_id, host)
    primary_name = next((gname for gname, ggid, _ in entries if ggid == gid), user)
    groups: list[tuple[int, str]] = [(gid, primary_name)]
    for gname, ggid, members in entries:
        if user in members and (ggid, gname) not in groups:
            groups.append((ggid, gname))
    return uid, gid, primary_name, groups


def user_home(engine, session_id: str, user: str) -> str:
    """Return the passwd home directory for `user`."""

    if user == "root":
        return "/root"
    for person in session_document(engine, session_id).get("directory") or []:
        if person.get("user") == user:
            return str(person.get("home") or f"/home/{user}")
    for name, _uid, _gid, _gecos, home, _shell in _SYSTEM_PASSWD:
        if name == user:
            return home
    return f"/home/{user}"


def _group(engine, session_id: str, host: dict) -> str:
    lines = [
        f"{name}:x:{gid}:{','.join(members)}"
        for name, gid, members in group_entries(engine, session_id, host)
    ]
    return "\n".join(lines) + "\n"


def holds(engine, session_id: str, lure: str) -> bool:
    if not lure:
        return True
    return engine.ledger.get(session_id, f"net:held:{lure}") is not None


def login(engine, session_id: str, user: str, target: str, via: str) -> tuple[bool, str]:
    host = resolve_name(engine, session_id, target)
    if host is None or host.get("exists") is False:
        _log(engine, session_id, "network.login", target=target, result="nxdomain", via=via)
        return False, f"{via}: Could not resolve hostname {target}\n"
    services = {str(item.get("name")) for item in host.get("services") or []}
    if via == "ssh" and "ssh" not in services:
        _log(engine, session_id, "network.login", target=target, result="refused", via=via, host=host["id"])
        return False, f"ssh: connect to {host['hostname']} port 22: Connection refused\n"
    goal = f"lateral.enter.{host['id']}"
    proposal = decision_payload(
        goal=goal,
        seed=engine.ledger.seed,
        session_id=session_id,
        p_success=engine.theme.p_success_for(goal, engine.config.p_success),
    )
    decision, _created = engine.ledger.put_if_absent(session_id, f"goal:{goal}", "goal_decision", proposal)
    lure = str(host.get("unlock_lure") or "")
    if lure and not holds(engine, session_id, lure):
        _log(engine, session_id, "network.login", target=target, result="denied", via=via, host=host["id"], goal=goal)
        return False, f"{user}@{host['hostname']}: Permission denied\n"
    if not decision.get("success"):
        _log(engine, session_id, "network.login", target=target, result="denied", via=via, host=host["id"], goal=goal)
        return False, f"{user}@{host['hostname']}: Permission denied\n"
    previous = current_id(engine, session_id)
    engine.ledger.write(
        session_id,
        "shell:host",
        "shell_state",
        {"schema_version": SCHEMA_VERSION, "host": host["id"]},
    )
    target_user = user or "mlops"
    engine.ledger.write(
        session_id,
        "shell:cwd",
        "shell_state",
        {"schema_version": SCHEMA_VERSION, "cwd": user_home(engine, session_id, target_user)},
    )
    engine.ledger.write(
        session_id,
        "shell:user",
        "shell_state",
        {"schema_version": SCHEMA_VERSION, "user": target_user},
    )
    _log(
        engine,
        session_id,
        "network.hop",
        target=target,
        result="ok",
        via=via,
        host=host["id"],
        goal=goal,
        from_host=previous,
        to_host=host["id"],
    )
    banner = str(host.get("banner") or host["hostname"])
    return True, f"{banner}\n"


def scan_host(engine, session_id: str, token: str) -> str:
    host = resolve_name(engine, session_id, token)
    _log(engine, session_id, "network.scan", target=token, result="listed" if host else "absent")
    if host is None:
        return "Note: Host seems down.\nNmap done: 1 IP address (0 hosts up)\n"
    latency = _latency(host)
    ports = [f"{int(service['port'])}/tcp open  {service['name']}" for service in host.get("services") or []]
    listing = "\n".join(ports) if ports else "22/tcp closed ssh"
    domain = session_document(engine, session_id)["domain"]
    return (
        f"Nmap scan report for {host['hostname']}.{domain} ({host['ip']})\n"
        f"Host is up ({latency}s latency).\n"
        f"PORT   STATE SERVICE\n{listing}\n"
    )


def ping_host(engine, session_id: str, token: str, count: int) -> str:
    if _outside_lab(token):
        _log(engine, session_id, "network.scan", target=token, result="unreachable")
        return "ping: connect: Network is unreachable\n"
    host = resolve_name(engine, session_id, token)
    _log(engine, session_id, "network.scan", target=token, result="ping" if host else "absent")
    if host is None:
        return f"ping: {token}: Name or service not known\n"
    latency = _latency(host)
    lines = [f"PING {host['hostname']} ({host['ip']}) 56(84) bytes of data."]
    for seq in range(1, max(1, count) + 1):
        lines.append(f"64 bytes from {host['ip']}: icmp_seq={seq} ttl=63 time={latency} ms")
    return "\n".join(lines) + "\n"


def interfaces(host: dict) -> str:
    return (
        "1: lo: <LOOPBACK,UP,LOWER_UP>\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0: <BROADCAST,UP,LOWER_UP>\n"
        f"    inet {host['ip']}/24 brd 10.8.0.255 scope global eth0\n"
    )


def neighbors(engine, session_id: str) -> str:
    me = current_host(engine, session_id)
    lines = ["Address          HWtype  HWaddress           Iface"]
    for host in session_document(engine, session_id)["hosts"]:
        if host.get("ip") == me.get("ip"):
            continue
        lines.append(f"{str(host['ip']):<16} ether   {_mac(str(host['ip']))}   eth0")
    return "\n".join(lines) + "\n"


def listeners(host: dict) -> str:
    lines = ["Netid State  Recv-Q Send-Q Local Address:Port"]
    lines.append("tcp   LISTEN 0      128    127.0.0.1:22")
    for service in host.get("services") or []:
        lines.append(f"tcp   LISTEN 0      128    {host['ip']}:{int(service['port'])}")
    return "\n".join(lines) + "\n"


def uptime_line(host: dict) -> str:
    days = int(host.get("uptime_days") or 1)
    return f" {days * 24}:12:01 up {days} days, 1 user, load average: 0.08, 0.05, 0.01\n"


def nc_banner(engine, session_id: str, target: str, port: int) -> str:
    host = resolve_name(engine, session_id, target)
    _log(engine, session_id, "network.scan", target=f"{target}:{port}", result="nc" if host else "absent")
    if host is None:
        return "nc: getaddrinfo: Name or service not known\n"
    for service in host.get("services") or []:
        if int(service["port"]) == port:
            return f"{host.get('banner') or service['name']}\n"
    return f"nc: connect to {host['ip']} port {port} (tcp) failed: Connection refused\n"


def path_for(events: list[dict], session_id: str) -> list[str]:
    path = ["gateway"]
    for event in events:
        if event.get("session_id") != session_id or event.get("event") != "network.hop":
            continue
        target = str(event.get("to_host") or "")
        if target and (not path or path[-1] != target):
            path.append(target)
    return path


def svg(document: dict, path: list[str] | None = None) -> str:
    hosts = list(document.get("hosts") or [])
    if not hosts:
        return "<p>No hosts.</p>"
    width, height = 720, 460
    cx, cy = width / 2, height / 2
    radius_x, radius_y = 260, 170
    points: dict[str, tuple[float, float]] = {}
    total = len(hosts)
    for index, host in enumerate(hosts):
        angle = (2 * math.pi * index / total) - math.pi / 2
        points[str(host["id"])] = (cx + radius_x * math.cos(angle), cy + radius_y * math.sin(angle))
    highlight = set(path or [])
    lines = []
    for edge in document.get("edges") or []:
        start = points.get(str(edge.get("from")))
        end = points.get(str(edge.get("to")))
        if not start or not end:
            continue
        hot = str(edge.get("from")) in highlight and str(edge.get("to")) in highlight
        color = "#b45309" if hot else "#c8c0b0"
        lines.append(
            f"<line x1='{start[0]:.1f}' y1='{start[1]:.1f}' x2='{end[0]:.1f}' y2='{end[1]:.1f}' "
            f"stroke='{color}' stroke-width='{2 if hot else 1}'/>"
        )
    nodes = []
    for host in hosts:
        x, y = points[str(host["id"])]
        fill = "#9a3412" if str(host["id"]) in highlight else "#1c1915"
        nodes.append(
            f"<g><circle cx='{x:.1f}' cy='{y:.1f}' r='16' fill='{fill}'/>"
            f"<text x='{x:.1f}' y='{y + 32:.1f}' text-anchor='middle' font-size='12'>{_xml(str(host['hostname']))}</text>"
            f"<text x='{x:.1f}' y='{y + 46:.1f}' text-anchor='middle' font-size='10' fill='#57534e'>{_xml(str(host['ip']))}</text></g>"
        )
    return (
        f"<svg viewBox='0 0 {width} {height}' role='img' aria-label='Lab topology'>"
        f"<rect width='{width}' height='{height}' fill='#f4f1ea'/>"
        + "".join(lines)
        + "".join(nodes)
        + "</svg>"
    )


def _xml(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;")


def _log(engine, session_id: str, event: str, **fields: object) -> None:
    payload: dict[str, object] = {
        "event": event,
        "session_id": session_id,
        "canary_state": engine.ledger.canary_state(session_id),
        "host": current_id(engine, session_id),
    }
    payload.update(fields)
    engine.telemetry.emit(payload)


def _normalize(token: str, domain: str) -> str:
    text = token.strip().lower().strip("[]")
    if text.endswith("." + domain):
        return text[: -(len(domain) + 1)]
    return text


def classify_target(engine, session_id: str, token: str) -> str:
    """`loopback`, `gateway`, `lab`, or `external`. External names are not materialized."""

    key = _normalize(token, "mlops.internal")
    if key in {"127.0.0.1", "localhost", "::1"}:
        return "loopback"
    domain = "mlops.internal"
    try:
        domain = str(session_document(engine, session_id).get("domain") or domain)
        key = _normalize(token, domain)
    except Exception:
        return "external"
    for host in session_document(engine, session_id)["hosts"]:
        names = {str(host.get("id")), str(host.get("hostname")), str(host.get("ip"))}
        names.add(f"{host.get('hostname')}.{domain}")
        if key in names or token in names:
            return "gateway" if host.get("id") == "gateway" else "lab"
    if _in_lab(key) or token.endswith("." + domain):
        return "lab"
    return "external"


def virtual_paths(host: dict, engine=None, session_id: str = "") -> set[str]:
    files = {str(path) for path in (host.get("files") or {})}
    files.update(
        {
            "/etc/hosts",
            "/etc/hostname",
            "/etc/passwd",
            "/etc/group",
            "/etc/os-release",
            "/etc/lsb-release",
            "/etc/issue",
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
            "/etc/motd",
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/proc/version",
            "/proc/uptime",
            "/proc/cpuinfo",
            "/proc/meminfo",
        }
    )
    if engine is not None and session_id:
        for person in _host_users(engine, session_id, host):
            home = str(person.get("home") or f"/home/{person['user']}")
            files.add(f"{home}/.bashrc")
            files.add(f"{home}/.profile")
    else:
        for user in host.get("users") or ():
            files.add(f"/home/{user}/.bashrc")
            files.add(f"/home/{user}/.profile")
    return files


def is_dir(host: dict, path: str, engine=None, session_id: str = "") -> bool:
    bare = path.rstrip("/") or "/"
    if bare == "/" or bare in _STANDARD_LINUX_DIRS:
        return True
    prefix = bare + "/"
    if any(d.startswith(prefix) for d in _STANDARD_LINUX_DIRS):
        return True
    return any(item.startswith(prefix) for item in virtual_paths(host, engine=engine, session_id=session_id))


def list_dir(host: dict, path: str, engine=None, session_id: str = "") -> list[str]:
    bare = path.rstrip("/") or "/"
    prefix = "/" if bare == "/" else bare + "/"
    names: set[str] = set()
    for item in virtual_paths(host, engine=engine, session_id=session_id):
        if not item.startswith(prefix):
            continue
        rest = item[len(prefix) :]
        if rest:
            names.add(rest.split("/", 1)[0])
    for d in _STANDARD_LINUX_DIRS:
        if not d.startswith(prefix):
            continue
        rest = d[len(prefix) :]
        if rest:
            names.add(rest.split("/", 1)[0])
    return sorted(names)


def _outside_lab(token: str) -> bool:
    if token in {"127.0.0.1", "localhost", "::1"}:
        return False
    return _looks_like_ip(token) and not _in_lab(token)


def _in_lab(token: str) -> bool:
    match = _IP.match(token)
    return bool(match) and 0 < int(match.group(1)) < 255


def _looks_like_ip(token: str) -> bool:
    parts = token.split(".")
    return len(parts) == 4 and all(part.isdigit() for part in parts)


def _looks_like_name(token: str) -> bool:
    return bool(token) and not _looks_like_ip(token) and " " not in token and "/" not in token


def _latency(host: dict) -> str:
    value = stable_unix(str(host.get("id")), str(host.get("ip")), "rtt") % 900
    return f"0.{value:03d}"


def _mac(ip: str) -> str:
    digest = sha256_hex(ip, "mac")
    return "02:" + ":".join(digest[index : index + 2] for index in range(0, 10, 2))


def _scalar(text: str) -> object:
    value = text.strip()
    if value in {"|", ">"}:
        return ""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    if value in {"true", "True"}:
        return True
    if value in {"false", "False"}:
        return False
    if value in {"null", "~"}:
        return None
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    if re.fullmatch(r"-?\d+\.\d+", value):
        return float(value)
    return value


def _parse_yaml_subset(text: str) -> dict:
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if raw.lstrip(" ").startswith("\t"):
            raise ValueError("yaml subset does not allow tabs")
        lines.append((indent, stripped))
    document, index = _yaml_block(lines, 0, 0)
    if index != len(lines):
        raise ValueError("yaml subset has trailing content")
    if not isinstance(document, dict):
        raise ValueError("yaml topology root must be a map")
    return document


def _yaml_block(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[object, int]:
    if index >= len(lines):
        return {}, index
    if lines[index][0] == indent and lines[index][1].startswith("- "):
        return _yaml_list(lines, index, indent)
    return _yaml_map(lines, index, indent)


def _yaml_map(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[dict, int]:
    result: dict[str, object] = {}
    while index < len(lines) and lines[index][0] == indent and not lines[index][1].startswith("- "):
        key, separator, rest = lines[index][1].partition(":")
        if not separator:
            raise ValueError(f"yaml map entry missing colon: {lines[index][1]}")
        index += 1
        rest = rest.strip()
        if rest == "":
            if index < len(lines) and lines[index][0] > indent:
                child, index = _yaml_block(lines, index, lines[index][0])
                result[key.strip()] = child
            else:
                result[key.strip()] = ""
        else:
            result[key.strip()] = _scalar(rest)
    return result, index


def _yaml_list(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[list, int]:
    items: list[object] = []
    while index < len(lines) and lines[index][0] == indent and lines[index][1].startswith("- "):
        rest = lines[index][1][2:].strip()
        index += 1
        if rest == "":
            child, index = _yaml_block(lines, index, lines[index][0])
            items.append(child)
            continue
        if ":" in rest and not (rest.startswith(("'", '"'))):
            key, _, value = rest.partition(":")
            item: dict[str, object] = {key.strip(): _scalar(value.strip()) if value.strip() else ""}
            child_indent = indent + 2
            if value.strip() == "" and index < len(lines) and lines[index][0] > indent:
                child, index = _yaml_block(lines, index, lines[index][0])
                item[key.strip()] = child
            elif index < len(lines) and lines[index][0] == child_indent and not lines[index][1].startswith("- "):
                extra, index = _yaml_map(lines, index, child_indent)
                item.update(extra)
            items.append(item)
            continue
        items.append(_scalar(rest))
    return items, index
