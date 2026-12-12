#!/usr/bin/env python3
"""Confirmed, exact-package removal. No autoremove, purge, or SSH changes."""
import base64
import fcntl
import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path("/var/lib/fsrdp-client-maintenance")
PACKAGE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9+._:-]*$")
CORES = {"xfce": {"xfce4-session"}, "mate": {"mate-session", "mate-session-manager"},
         "plasma": {"plasma-workspace", "plasma5-workspace"}}
PROTECTED = re.compile(
    r"^(openssh|ssh|sudo|systemd|dbus|apt|dpkg|rpm|python|bash|coreutils|glibc|libc6|gnome-remote-desktop|"
    r"kernel|linux-image|linux-base|network|netplan|iproute|grub|init|libpam|pam|polkit|"
    r"policykit|accountsservice|passwd|shadow|util-linux|openssl|ca-certificates|ssl-cert|"
    r"gdm|lightdm|sddm|xdm|lxdm|slim|task-.*desktop)(?:$|[-.0-9])")
ENV = dict(os.environ, PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C", LANG="C",
           DEBIAN_FRONTEND="noninteractive", DPKG_FORCE="")
ENV.pop("PYTHONPATH", None)
ENV.pop("PYTHONHOME", None)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def run(args, timeout=40, check=True):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True, env=ENV, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError("Command failed: " + " ".join(args[:3]) + "\n" + result.stdout[-16000:])
    return result


def secure(path, directory=False):
    info = path.lstat()
    if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
        raise RuntimeError("Untrusted maintenance path: " + str(path))
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise RuntimeError("Unexpected maintenance path type: " + str(path))


def read(path, limit=4 * 1024 * 1024):
    secure(path)
    if path.stat().st_size > limit:
        raise RuntimeError("Maintenance record is too large: " + str(path))
    return path.read_text(encoding="utf-8")


def write(path, value, public=False):
    target = path.with_name(path.name + ".next")
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(str(target), 0o644 if public else 0o600)
    os.replace(str(target), str(path))


def identity():
    if platform.system() != "Linux":
        raise RuntimeError("Linux is required. Windows components cannot be removed.")
    fields = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value.strip().strip("'\"")
    distribution = fields.get("ID", "")
    if distribution in ("debian", "ubuntu", "kali", "linuxmint", "pop"):
        backend = "dpkg"
    elif distribution in ("alt", "altlinux"):
        backend = "rpm"
    else:
        raise RuntimeError("Unsupported Linux distribution: " + distribution)
    if not Path("/run/systemd/system").is_dir():
        raise RuntimeError("A running systemd is required for an independent removal job.")
    return distribution + "|" + fields.get("VERSION_ID", "") + "|" + backend + "|" + platform.machine(), backend


def inventory(backend):
    packages = {}
    if backend == "dpkg":
        fmt = "${binary:Package}\t${Version}\t${Status}\t${Essential}\t${Protected}\t${Priority}\t${Depends}\t${Pre-Depends}\t${Recommends}\t${Provides}\n"
        lines = run(["dpkg-query", "-W", "-f=" + fmt]).stdout.splitlines()
        for line in lines:
            fields = line.split("\t")
            if len(fields) != 10 or not PACKAGE.fullmatch(fields[0]):
                raise RuntimeError("Unrecognized dpkg inventory; no packages will be removed.")
            name, version, state, essential, protected, priority, depends, predepends, recommends, provides = fields
            if state.endswith(" ok not-installed") or state.endswith(" ok config-files"):
                continue
            if not state.endswith(" ok installed"):
                raise RuntimeError("An incomplete package transaction must be repaired first: " + name)
            packages[name] = {"version": version, "protected": essential == "yes" or protected == "yes" or
                              priority in ("required", "important") or state.startswith("hold "),
                              "requires": depends + "," + predepends + "," + recommends, "provides": provides}
    else:
        fmt = "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t[%{REQUIRENAME} ]\t[%{PROVIDENAME} ]\n"
        for line in run(["rpm", "-qa", "--qf", fmt]).stdout.splitlines():
            fields = line.split("\t")
            if len(fields) != 4 or not PACKAGE.fullmatch(fields[0]) or fields[0] in packages:
                raise RuntimeError("Ambiguous RPM inventory; no packages will be removed.")
            packages[fields[0]] = {"version": fields[1], "protected": False,
                                   "requires": fields[2], "provides": fields[3]}
    return packages


def base(name):
    return name.split(":", 1)[0]


def versions(packages):
    return {name: item["version"] for name, item in packages.items()}


def snapshot(text):
    result = {}
    for line in text.splitlines():
        fields = line.split("|")
        if len(fields) != 2 or not PACKAGE.fullmatch(fields[0]) or fields[0] in result:
            raise RuntimeError("Invalid package ownership snapshot.")
        result[fields[0]] = fields[1]
    return result


def ownership(os_id, packages):
    owned = {}
    desktops = set()
    evidence = []
    known_preexisting = set()
    if not ROOT.exists():
        return owned, desktops, evidence
    secure(ROOT, True)
    records = sorted((path for path in ROOT.iterdir() if re.fullmatch(r"[a-f0-9]{32}", path.name)),
                     key=lambda path: path.stat().st_mtime)
    for path in records:
        try:
            secure(path, True)
            if read(path / "mode").strip() != "rdp-install" or read(path / "identity").strip() != os_id:
                continue
            desktop = read(path / "desktop-choice").strip()
            if desktop not in CORES:
                continue
            selection = read(path / "selection")
            new = {}
            # Inst pkg [old-version] (...) is an upgrade, not FSRDP ownership.
            for line in selection.splitlines():
                match = re.match(r"^Inst ([a-zA-Z0-9+._:-]+) \(([^ ]+)(?: |[)])", line)
                if match:
                    new[base(match.group(1))] = match.group(2)
            modern = (path / "package-install-complete").exists()
            if modern:
                before = snapshot(read(path / "packages-before"))
                after = snapshot(read(path / "packages-after"))
                for name in before:
                    if name not in owned:
                        known_preexisting.add(name)
                added = {name: version for name, version in after.items()
                         if name not in before and base(name) in new}
                proof = {"before": before, "after": after}
            else:
                if read(path / "status.txt").strip() != "complete":
                    continue
                # Legacy installers retained the confirmed solver result. Only
                # successful jobs with explicitly new Inst entries are accepted.
                added = {name: value["version"] for name, value in packages.items()
                         if base(name) in new and value["version"] == new[base(name)]}
                proof = {"selection": selection}
            evidence.append({"job": path.name, "desktop": desktop, "proof": digest(proof)})
            for name, version in added.items():
                if name not in known_preexisting:
                    owned.setdefault(name, set()).add(version)
                    desktops.add(desktop)
        except (OSError, RuntimeError, UnicodeError):
            # Missing, incomplete or untrusted legacy records prove nothing.
            continue
    verified = {name for name, allowed in owned.items()
                if name in packages and packages[name]["version"] in allowed}
    return verified, desktops, evidence


def dependencies(packages, backend):
    providers = {}
    for name, data in packages.items():
        caps = {name, base(name)}
        if backend == "dpkg":
            caps.update(re.findall(r"(?:^|,)\s*([a-zA-Z0-9][a-zA-Z0-9+._-]*)", data["provides"]))
        else:
            caps.update(data["provides"].split())
        for cap in caps:
            providers.setdefault(cap, set()).add(name)
    result = {}
    for name, data in packages.items():
        if backend == "dpkg":
            names = re.findall(r"(?:^|[,|])\s*([a-zA-Z0-9][a-zA-Z0-9+._-]*)", data["requires"])
        else:
            names = data["requires"].split()
        result[name] = set()
        for requirement in names:
            result[name].update(providers.get(requirement, set()))
    return result


def selection(packages, backend, owned, desktops, full):
    rdp = {name for name in packages if base(name) in ("xrdp", "xorgxrdp")}
    wanted = set(rdp)
    if full:
        wanted.update(owned)
    retained = {}
    for name in list(wanted):
        if packages[name]["protected"] or PROTECTED.match(base(name)):
            wanted.remove(name)
            retained[name] = "protected / essential / held"
    graph = dependencies(packages, backend)
    while True:
        shared = {}
        for consumer in set(packages) - wanted:
            for name in graph[consumer] & wanted:
                shared[name] = "required or recommended by " + consumer
        if not shared:
            break
        wanted.difference_update(shared)
        retained.update(shared)
    cores = {name for name in wanted if any(base(name) in CORES[item] for item in desktops)}
    if full and not cores:
        raise RuntimeError("No removable desktop session has proven FSRDP ownership, or another installed component needs it.")
    if not wanted:
        raise RuntimeError("No safely removable xrdp components were found. Check shared dependencies or package holds.")
    return sorted(wanted), retained


def removal_command(backend, names, dry):
    if not names or any(not PACKAGE.fullmatch(name) for name in names):
        raise RuntimeError("Invalid exact package list.")
    if backend == "dpkg":
        safety = ["--no-force-depends", "--no-force-depends-version", "--no-force-remove-essential",
                  "--no-force-remove-reinstreq", "--no-force-hold"]
        return ["dpkg"] + safety + (["--no-act"] if dry else []) + ["--remove"] + names
    return ["rpm"] + (["--test"] if dry else []) + ["--erase"] + names


def locked(wait=False):
    if not ROOT.exists():
        os.mkdir(str(ROOT), 0o711)
    secure(ROOT, True)
    path = ROOT / "maintenance.lock"
    if path.exists():
        secure(path)
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    stream = os.fdopen(fd, "w")
    for attempt in range(31 if wait else 1):
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return stream
        except OSError:
            if wait and attempt < 30:
                time.sleep(1)
                continue
            stream.close()
            raise RuntimeError("Another FSRDP maintenance operation is running.")


def job_path(request):
    key = request.get("id", "")
    if not re.fullmatch(r"[a-f0-9]{32}", key):
        raise RuntimeError("Invalid removal job identifier.")
    return ROOT / ("removal-" + key)


def validate(request, path):
    secure(ROOT, True)
    secure(path, True)
    plan = json.loads(read(path / "manifest.json"))
    if not hmac.compare_digest(digest(plan), request.get("token", "")):
        raise RuntimeError("The removal confirmation does not match the saved plan.")
    if time.time() - plan["created"] > 900 or time.time() < plan["created"] - 30:
        raise RuntimeError("The removal plan expired. Prepare a fresh plan.")
    os_id, backend = identity()
    packages = inventory(backend)
    owned, desktops, evidence = ownership(os_id, packages)
    if os_id != plan["os"] or digest(packages) != plan["inventory"] or digest(evidence) != plan["evidence"]:
        raise RuntimeError("OS, installed packages or ownership records changed after confirmation.")
    names, retained = selection(packages, backend, owned, desktops, plan["full"])
    if names != plan["names"] or retained != plan["retained"]:
        raise RuntimeError("The exact removal list changed. Prepare a fresh plan.")
    if hashlib.sha256((path / "worker.py").read_bytes()).hexdigest() != plan["worker"]:
        raise RuntimeError("The saved removal worker changed.")
    secure(path / "worker.py")
    return plan, packages


def inspect():
    os_id, backend = identity()
    packages = inventory(backend)
    owned, desktops, evidence = ownership(os_id, packages)
    allowed = False
    reason = "No reliable record of an FSRDP-installed desktop was found."
    try:
        selection(packages, backend, owned, desktops, True)
        allowed = True
        reason = ""
    except RuntimeError as error:
        reason = str(error)
    return {"ok": True, "os": os_id, "rdp": any(base(name) in ("xrdp", "xorgxrdp") for name in packages),
            "desktop": allowed, "desktops": sorted(desktops), "reason": reason}


def prepare(request):
    with locked():
        os_id, backend = identity()
        packages = inventory(backend)
        owned, desktops, evidence = ownership(os_id, packages)
        full = request.get("mode") == "desktop"
        if request.get("mode") not in ("rdp", "desktop"):
            raise RuntimeError("Invalid removal mode.")
        names, retained = selection(packages, backend, owned, desktops, full)
        probe = run(removal_command(backend, names, True), timeout=50)
        if digest(inventory(backend)) != digest(packages):
            raise RuntimeError("Package inventory changed during the removal preflight.")
        path = job_path(request)
        os.mkdir(str(path), 0o711)
        script = base64.b64decode(request["worker64"], validate=True)
        if len(script) > 131072:
            raise RuntimeError("Invalid removal worker size.")
        fd = os.open(str(path / "worker.py"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(script)
        plan = {"os": os_id, "backend": backend, "created": time.time(), "full": full, "names": names,
                "versions": versions(packages), "inventory": digest(packages), "evidence": digest(evidence),
                "retained": retained, "worker": hashlib.sha256(script).hexdigest(), "desktops": sorted(desktops)}
        write(path / "manifest.json", canonical(plan).decode("ascii"))
        description = "Server: " + os_id + "\nAction: " + ("Remove xrdp and FSRDP-owned desktop" if full else "Remove xrdp only")
        description += "\n\nExact package removal list:\n" + "\n".join(name + " = " + packages[name]["version"] for name in names)
        if retained:
            description += "\n\nRetained packages:\n" + "\n".join(name + ": " + retained[name] for name in sorted(retained))
        description += "\n\nNo autoremove, purge, desktop/boot switch, accounts or SSH changes.\n"
        description += "Active RDP sessions can end. Configuration and home directories are retained.\n"
        description += "Package versions are not automatically restored on failure.\nBackup/log directory: " + str(path)
        write(path / "plan.txt", description, True)
        write(path / "log.txt", "Removal preflight (no changes):\n" + probe.stdout, True)
        write(path / "status.txt", "prepared\n", True)
        return {"ok": True, "id": request["id"], "token": digest(plan), "description": description}


def start(request):
    with locked():
        path = job_path(request)
        validate(request, path)
        fd = os.open(str(path / "started"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)  # A confirmed plan is dispatched at most once, even if SSH drops.
        write(path / "status.txt", "running\n", True)
        unit = "fsrdp-remove-" + request["id"]
        try:
            run(["systemd-run", "--quiet", "--unit=" + unit, "--property=Type=oneshot",
                 sys.executable, "-I", str(path / "worker.py"), "apply",
                 base64.b64encode(canonical(request)).decode("ascii")], timeout=20)
        except Exception as error:
            with open(str(path / "log.txt"), "a", encoding="utf-8") as stream:
                stream.write("Dispatch failed: " + str(error) + "\n")
            write(path / "status.txt", "failed\n", True)
            raise
        return {"ok": True, "id": request["id"]}


def apply(request):
    path = job_path(request)
    service_states = {}
    try:
        # systemd may start the worker before the dispatch command releases its lock.
        with locked(wait=True):
            plan, packages = validate(request, path)
            backend, names = plan["backend"], plan["names"]
            with open(str(path / "log.txt"), "a", encoding="utf-8", buffering=1) as log:
                log.write("Confirmed exact-package removal started.\n")
                os.dup2(log.fileno(), 1)
                os.dup2(log.fileno(), 2)
                print(run(removal_command(backend, names, True), timeout=50).stdout, flush=True)
                backup = path / "backup"
                os.mkdir(str(backup), 0o700)
                write(backup / "packages.json", canonical(plan["versions"]).decode("ascii"))
                if Path("/etc/xrdp").is_dir():
                    with tarfile.open(str(backup / "xrdp-config.tar"), "w", dereference=False) as archive:
                        archive.add("/etc/xrdp", arcname="etc/xrdp")
                for unit in ("xrdp.service", "xrdp-sesman.service"):
                    state_text = run(["systemctl", "show", "-p", "LoadState", "-p", "ActiveState",
                                      "-p", "UnitFileState", unit], check=False).stdout
                    values = dict(line.split("=", 1) for line in state_text.splitlines() if "=" in line)
                    service_states[unit] = values
                write(backup / "services.json", canonical(service_states).decode("ascii"))
                # Check again after backup and immediately before touching services.
                if digest(inventory(backend)) != plan["inventory"]:
                    raise RuntimeError("Packages changed while the backup was being prepared.")
                for unit, values in service_states.items():
                    if values.get("LoadState") == "loaded":
                        run(["systemctl", "disable", "--now", unit], timeout=60)
                print("Removing: " + ", ".join(names), flush=True)
                result = subprocess.run(removal_command(backend, names, False), env=ENV)
                if result.returncode:
                    raise RuntimeError("Package removal failed (exit %d). Some packages may already have been removed." % result.returncode)
                after = inventory(backend)
                remaining = set(names) & set(after)
                untouched = {name: version for name, version in plan["versions"].items() if name not in names}
                if remaining or versions(after) != untouched:
                    raise RuntimeError("Final package check failed. Inspect the log before repeating removal.")
                run(["systemctl", "daemon-reload"])
                for unit in service_states:
                    if run(["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0:
                        raise RuntimeError("An xrdp service is still active after package removal.")
                print("Removal complete; exact package absence verified. SSH packages and other packages are unchanged.", flush=True)
                print("Configuration backup: " + str(backup), flush=True)
                write(path / "status.txt", "complete\n", True)
    except Exception as error:
        with open(str(path / "log.txt"), "a", encoding="utf-8") as log:
            log.write("FAILED: " + str(error) + "\nPackage removal has no automatic package rollback.\n")
        # Only restore previous xrdp service states if its package still exists.
        try:
            _, backend = identity()
            current = inventory(backend)
            if any(base(name) == "xrdp" for name in current):
                run(["systemctl", "daemon-reload"], check=False)
                for unit, values in service_states.items():
                    enabled = values.get("UnitFileState", "")
                    if enabled in ("enabled", "enabled-runtime"):
                        args = ["systemctl", "enable"] + (["--runtime"] if enabled == "enabled-runtime" else []) + [unit]
                        run(args, check=False)
                    if values.get("ActiveState") == "active":
                        run(["systemctl", "start", unit], timeout=60, check=False)
        except Exception:
            pass
        write(path / "status.txt", "failed\n", True)
        return 1
    return 0


def main():
    if os.geteuid() != 0:
        raise RuntimeError("Administrative access is required.")
    os.umask(0o077)
    request = json.loads(base64.b64decode(sys.argv[2], validate=True).decode("utf-8"))
    action = sys.argv[1]
    if action == "apply":
        return apply(request)
    if action == "inspect":
        response = inspect()
    elif action == "plan":
        response = prepare(request)
    elif action == "start":
        response = start(request)
    else:
        raise RuntimeError("Unknown removal action.")
    print("__FSRDP_REMOVAL64__=" + base64.b64encode(canonical(response)).decode("ascii"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        response = {"ok": False, "error": str(error)}
        print("__FSRDP_REMOVAL64__=" + base64.b64encode(canonical(response)).decode("ascii"))
        sys.exit(0)
