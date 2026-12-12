#!/usr/bin/env python3
"""Explicit APT mirror repair. Never installs packages or changes SSH policy."""
import base64
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

ROOT = pathlib.Path("/var/lib/fsrdp-client-maintenance")
PREFIX = "__FSRDP_REPOSITORY64__="
ALLOWED = {
    "ubuntu": {"archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com",
               "mirror.yandex.ru", "mirror.selectel.ru"},
    "debian": {"deb.debian.org", "security.debian.org",
               "mirror.yandex.ru", "mirror.selectel.ru", "archive.debian.org"}
}

def fail(message):
    raise RuntimeError(message)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def protected(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        fail("Unsafe owner, permissions or file type: " + str(path))
    return info

def system_info():
    protected(pathlib.Path("/etc"), True)
    os_path = pathlib.Path("/etc/os-release")
    if os_path.is_symlink():
        if os_path.resolve() != pathlib.Path("/usr/lib/os-release"):
            fail("Unexpected os-release symlink.")
        protected(pathlib.Path("/usr"), True)
        protected(pathlib.Path("/usr/lib"), True)
        protected(pathlib.Path("/usr/lib/os-release"))
    else:
        protected(os_path)
    values = {}
    for line in pathlib.Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, value = line.split("=", 1)
        try:
            parts = shlex.split(value)
            values[key] = parts[0] if len(parts) == 1 else ""
        except ValueError:
            fail("Invalid os-release data.")
    distro = values.get("ID", "")
    release = values.get("VERSION_CODENAME", values.get("UBUNTU_CODENAME", ""))
    if distro not in ALLOWED:
        fail("Automatic mirror repair is available only for Ubuntu and Debian. Other repository configurations are unchanged.")
    if not re.fullmatch(r"[a-z][a-z0-9-]*", release):
        fail("A concrete release codename is required. No release migration is performed.")
    architecture = subprocess.check_output(["dpkg", "--print-architecture"], timeout=5, text=True).strip()
    return {"distribution": distro, "version": values.get("VERSION_ID", ""),
            "codename": release, "architecture": architecture}

def sources_snapshot():
    protected(pathlib.Path("/etc/apt"), True)
    parts = pathlib.Path("/etc/apt/sources.list.d")
    if parts.exists() or parts.is_symlink():
        protected(parts, True)
    paths = []
    primary = pathlib.Path("/etc/apt/sources.list")
    if primary.exists() or primary.is_symlink():
        paths.append(primary)
    if parts.exists():
        paths.extend(sorted(p for p in parts.iterdir() if p.suffix in (".list", ".sources")))
    if not paths or len(paths) > 64:
        fail("Missing or excessive APT source files.")
    snapshot = []
    total = 0
    for path in paths:
        info = protected(path)
        if info.st_size > 512 * 1024:
            fail("APT source file is too large.")
        data = path.read_bytes()
        total += len(data)
        if total > 2 * 1024 * 1024:
            fail("APT source configuration is too large.")
        text = data.decode("utf-8")
        snapshot.append({"path": str(path), "sha256": digest(data), "mode": stat.S_IMODE(info.st_mode),
                         "uid": info.st_uid, "gid": info.st_gid, "text": text})
    return snapshot

def security_archive_uri(uri):
    parsed = urlsplit(uri)
    return (parsed.scheme in ("http", "https") and not parsed.username and not parsed.password
            and parsed.hostname in ("security.debian.org", "deb.debian.org")
            and parsed.port is None and not parsed.query and not parsed.fragment
            and parsed.path.rstrip("/") == "/debian-security")

def obsolete_uri(uri):
    parsed = urlsplit(uri)
    return parsed.scheme in ("http", "https") and not parsed.username and not parsed.password and parsed.hostname in ALLOWED["debian"]

def transform(source, old="", target="", disable_suite=""):
    text = source["text"]
    records = []
    if source["path"].endswith(".list"):
        output = []
        for line in text.splitlines(True):
            match = re.match(r"^\s*(deb(?:-src)?)\s+(?:\[([^\]]*)\]\s+)?(\S+)\s+(\S+)(?:\s|$)", line)
            if match:
                options, uri, suite = match.group(2) or "", match.group(3), match.group(4)
                insecure = bool(re.search(r"(?:^|\s)(?:trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)\s*=\s*yes(?:\s|$)", options, re.I))
                records.append({"uri": uri, "suites": [suite], "file": source["path"], "insecure": insecure})
                if disable_suite and suite == disable_suite:
                    if insecure or not obsolete_uri(uri):
                        fail("An obsolete suite is mixed with an unsupported or insecure source. Review it manually.")
                    line = "# FSRDP disabled obsolete " + disable_suite + ": " + line
                elif uri == old:
                    line = line[:match.start(3)] + target + line[match.end(3):]
            output.append(line)
        return records, "".join(output)
    chunks = re.split(r"(\r?\n[ \t]*\r?\n)", text)
    for index in range(0, len(chunks), 2):
        block = chunks[index]
        fields, active_field = {}, ""
        for line in block.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            match = re.match(r"^([A-Za-z][A-Za-z-]*):\s*(.*)$", line)
            if match:
                active_field = match.group(1).lower()
                if active_field in fields:
                    fail("Duplicate deb822 source field: " + source["path"])
                fields[active_field] = match.group(2)
            elif line[:1].isspace() and active_field:
                fields[active_field] += " " + line.strip()
            else:
                fail("Invalid deb822 source stanza: " + source["path"])
        if fields.get("enabled", "yes").lower() == "no":
            continue
        if not set(fields.get("types", "").split()).intersection({"deb", "deb-src"}):
            continue
        uris, suites = fields.get("uris", "").split(), fields.get("suites", "").split()
        insecure = any(fields.get(key, "no").lower() == "yes" for key in
                       ("trusted", "allow-insecure", "allow-weak", "allow-downgrade-to-insecure"))
        for uri in uris:
            records.append({"uri": uri, "suites": suites, "file": source["path"], "insecure": insecure})
        if disable_suite and disable_suite in suites:
            if insecure or not uris or any(not obsolete_uri(uri) for uri in uris):
                fail("An obsolete deb822 suite is mixed with an unsupported or insecure source. Review it manually.")
            remaining = [suite for suite in suites if suite != disable_suite]
            if remaining:
                result, active_field = [], ""
                for line in block.splitlines(True):
                    field = re.match(r"^([A-Za-z][A-Za-z-]*):", line)
                    if field:
                        active_field = field.group(1).lower()
                    elif not line[:1].isspace() and not line.lstrip().startswith("#"):
                        active_field = ""
                    if active_field == "suites" and not line.lstrip().startswith("#"):
                        line = re.sub(r"(?<!\S)" + re.escape(disable_suite) + r"(?!\S)", "", line)
                    result.append(line)
                chunks[index] = "".join(result)
            elif "enabled" in fields:
                if fields["enabled"].lower() not in ("yes", "no"):
                    fail("Nonstandard Enabled field requires manual review.")
                chunks[index] = re.sub(r"(?im)^Enabled:[^\r\n]*", "Enabled: no", block)
            else:
                chunks[index] = "# FSRDP disabled obsolete " + disable_suite + "\nEnabled: no\n" + block
            continue
        if old and old in uris:
            result, active_field = [], ""
            for line in block.splitlines(True):
                match = re.match(r"^([A-Za-z][A-Za-z-]*):", line)
                if match:
                    active_field = match.group(1).lower()
                elif not line[:1].isspace() and not line.lstrip().startswith("#"):
                    active_field = ""
                if active_field == "uris" and not line.lstrip().startswith("#"):
                    line = re.sub(r"(?<!\S)" + re.escape(old) + r"(?!\S)", lambda _: target, line)
                result.append(line)
            chunks[index] = "".join(result)
    return records, "".join(chunks)

def inventory(info, snapshot):
    groups = {}
    for source in snapshot:
        records, _ = transform(source)
        for record in records:
            uri = urlsplit(record["uri"])
            suites = record["suites"]
            if uri.scheme not in ("http", "https") or uri.username or uri.password or uri.query or uri.fragment:
                continue
            if uri.hostname not in ALLOWED[info["distribution"]]:
                continue
            codename = info["codename"]
            if not suites or any(s not in (codename, codename + "-updates", codename + "-security",
                                         codename + "-backports", codename + "-proposed") for s in suites):
                continue
            if record["insecure"]:
                continue
            group = groups.setdefault(record["uri"], {"uri": record["uri"], "suites": [], "files": []})
            for key, items in (("suites", suites), ("files", [record["file"]])):
                group[key] = sorted(set(group[key] + items))
    obsolete = []
    if info["distribution"] == "debian" and info["codename"] == "bullseye":
        for source in snapshot:
            records, _ = transform(source)
            for record in records:
                if "bullseye-backports" in record["suites"] and not record["insecure"] and obsolete_uri(record["uri"]):
                    obsolete.append({"uri": record["uri"], "suites": ["bullseye-backports"], "files": [record["file"]]})
    archived_security = []
    if info["distribution"] == "debian" and info["codename"] == "bullseye":
        for source in snapshot:
            records, _ = transform(source)
            for record in records:
                if (record["suites"] == ["bullseye-security"] and not record["insecure"]
                        and security_archive_uri(record["uri"])):
                    archived_security.append({"uri": record["uri"], "suites": record["suites"],
                                              "files": [record["file"]]})
    return {"ok": True, "os": info, "sources": list(groups.values()), "obsolete": obsolete,
            "archived_security": archived_security}

def ensure_root():
    if ROOT.exists() or ROOT.is_symlink():
        protected(ROOT, True)
    else:
        ROOT.mkdir(mode=0o711)
    lock = ROOT / "maintenance.lock"
    if lock.exists() or lock.is_symlink():
        protected(lock)
    fd = os.open(str(lock), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd

def run_update(job, source_root=None):
    log = job / ("probe.log" if source_root else "apply.log")
    command = ["apt-get", "-o", "Acquire::Retries=0", "-o", "Acquire::http::Timeout=10",
               "-o", "Acquire::https::Timeout=10", "-o", "APT::Update::Error-Mode=any",
               "-o", "Acquire::https::Verify-Peer=true", "-o", "Acquire::https::Verify-Host=true",
               "-o", "Acquire::AllowInsecureRepositories=false",
               "-o", "Acquire::AllowDowngradeToInsecureRepositories=false",
               "-o", "APT::Get::AllowUnauthenticated=false"]
    lists = None
    if source_root:
        lists = job / "lists"
        lists.mkdir(mode=0o700)
        (lists / "partial").mkdir(mode=0o700)
        probe_config = job / "probe.conf"
        probe_config.write_text("#clear APT::Update::Post-Invoke;\n#clear APT::Update::Post-Invoke-Success;\n", encoding="ascii")
        command += ["-c", str(probe_config), "-o", "Dir::Etc::sourcelist=" + str(source_root / "sources.list"),
                    "-o", "Dir::Etc::sourceparts=" + str(source_root / "sources.list.d"),
                    "-o", "Dir::State::lists=" + str(lists), "-o", "APT::Sandbox::User=root",
                    "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=",
                    "-o", "APT::Update::Post-Invoke::=", "-o", "APT::Update::Post-Invoke-Success::="]
    command.append("update")
    timed_out = False
    with log.open("wb") as output:
        proc = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT,
                                start_new_session=True, env=dict(os.environ, LC_ALL="C", LANG="C"))
        try:
            code = proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            code = 124
    if code != 0:
        with log.open("rb") as stream:
            stream.seek(max(0, log.stat().st_size - 5000))
            detail = stream.read().decode("utf-8", "replace")
        detail = re.sub(r"(https?://)[^/\s@]+@", r"\1[redacted]@", detail)
        fail(("Package index update timed out (60 seconds)." if timed_out else
              "Package index update failed. All configured sources must succeed.") +
             "\n" + detail + "\nLog: " + str(log))
    return lists

def atomic_write(path, data, metadata):
    protected(path.parent, True)
    fd, temporary = tempfile.mkstemp(prefix=".fsrdp-mirror-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchown(output.fileno(), metadata["uid"], metadata["gid"])
            os.fchmod(output.fileno(), metadata["mode"])
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, str(path))
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def build_plan(request, info, snapshot):
    kind = request.get("kind", "mirror")
    if kind not in ("mirror", "disable-obsolete", "archive-security"):
        fail("Unsupported repository operation.")
    disable_suite = request.get("suite", "") if kind == "disable-obsolete" else ""
    if kind == "disable-obsolete" and (info["distribution"] != "debian" or info["codename"] != "bullseye" or disable_suite != "bullseye-backports"):
        fail("This automatic disable action applies only to the discontinued bullseye-backports suite on Debian 11.")
    archive_uris = set()
    if kind == "archive-security":
        if info["distribution"] != "debian" or info["codename"] != "bullseye":
            fail("Security archive migration applies only to Debian 11 bullseye.")
        archive_uris = {source["uri"] for source in inventory(info, snapshot)["archived_security"]}
        if not archive_uris:
            fail("No eligible active bullseye-security source was found. No sources changed.")
    old, target = request.get("source", ""), request.get("target", "").rstrip("/")
    if kind == "archive-security":
        old, target = "", "https://archive.debian.org/debian-security"
    selected = next((s for s in inventory(info, snapshot)["sources"] if s["uri"] == old), None)
    if kind == "archive-security":
        selected = {"suites": ["bullseye-security"]}
    if kind == "mirror" and not selected:
        fail("The selected source is not an official source for this release.")
    if kind == "disable-obsolete" and not inventory(info, snapshot)["obsolete"]:
        fail("No eligible active bullseye-backports entries were found.")
    uri = urlsplit(target)
    if kind == "mirror" and (uri.scheme != "https" or not uri.hostname or uri.netloc != uri.hostname or
            not re.fullmatch(r"[a-z0-9.-]+", uri.hostname) or not re.fullmatch(r"[A-Za-z0-9./-]*", uri.path) or
            uri.username or uri.password or uri.query or uri.fragment):
        fail("The replacement must be an HTTPS repository URL without credentials, query or fragment.")
    if kind == "mirror" and (any(c.isspace() for c in target) or len(target) > 2048 or target == old.rstrip("/")):
        fail("Invalid or unchanged replacement URL.")
    identifier = request.get("id", "")
    if not re.fullmatch(r"[a-f0-9]{32}", identifier):
        fail("Invalid repair job identifier.")
    job = ROOT / ("mirror-" + identifier)
    job.mkdir(mode=0o700)
    candidate = job / "candidate"
    candidate.mkdir(mode=0o700)
    (candidate / "sources.list.d").mkdir(mode=0o700)
    backup = job / "backup"
    backup.mkdir(mode=0o700)
    changes = []
    for number, source in enumerate(snapshot):
        records, rewritten = transform(source, old, target, disable_suite)
        if kind == "archive-security":
            if any(record["uri"] in archive_uris and record["suites"] != ["bullseye-security"] for record in records):
                fail("A security URI also serves another release. Review mixed suites manually.")
            for archive_uri in sorted(archive_uris):
                records, rewritten = transform(dict(source, text=rewritten), archive_uri, target)
        if any(record["insecure"] for record in records):
            fail("A configured source bypasses signature checks. Repair it manually before continuing.")
        relative = "sources.list" if source["path"] == "/etc/apt/sources.list" else "sources.list.d/" + pathlib.Path(source["path"]).name
        data = rewritten.encode("utf-8")
        (candidate / relative).write_bytes(data)
        if rewritten != source["text"]:
            original = source["text"].encode("utf-8")
            (backup / (str(number) + ".source")).write_bytes(original)
            changes.append({"source": source, "after64": base64.b64encode(data).decode("ascii"),
                            "afterhash": digest(data)})
    if not changes:
        fail("No matching active source entry was found.")
    if not (candidate / "sources.list").exists():
        (candidate / "sources.list").write_text("", encoding="utf-8")
    lists = run_update(job, candidate)
    # APT has checked signatures. Require signed Release metadata for each target pocket.
    for suite in (selected["suites"] if kind in ("mirror", "archive-security") else []):
        prefix = (uri.netloc + uri.path.rstrip("/")).replace("/", "_") + "_dists_" + suite + "_"
        release = next((lists / (prefix + suffix) for suffix in ("InRelease", "Release")
                        if (lists / (prefix + suffix)).is_file()), None)
        if release is None:
            fail("No verified Release metadata was found for the replacement mirror: " + suite)
        content = release.read_text(encoding="utf-8", errors="replace")
        codename = re.search(r"^Codename:\s*(\S+)", content, re.M)
        signed_suite = re.search(r"^Suite:\s*(\S+)", content, re.M)
        if (not codename or codename.group(1) not in (info["codename"], suite) or
                not (codename.group(1) == suite or (signed_suite and signed_suite.group(1) == suite))):
            fail("Signed metadata does not match the requested release pocket: " + suite)
    manifest = {"created": time.time(), "os": info, "snapshot": snapshot, "changes": changes,
                "source": old, "target": target, "kind": kind, "suite": disable_suite}
    raw = json.dumps(manifest, ensure_ascii=True, sort_keys=True).encode("utf-8")
    (job / "manifest.json").write_bytes(raw)
    heading = ("Source: " + old + "\nReplacement: " + target + "\nSuites: " + ", ".join(selected["suites"])) if kind == "mirror" else ("Disable only obsolete suite: " + disable_suite + "\nNo packages are installed, removed or downgraded.")
    if kind == "archive-security":
        heading = ("Debian 11 bullseye-security: " + ", ".join(sorted(archive_uris)) +
                   "\nReplacement: " + target +
                   "\nOnly bullseye-security is moved; other suites and sources are unchanged." +
                   "\nDebian 11 LTS ended on 2026-08-31. This archive provides historical packages, not ongoing security support." +
                   "\nNo signature or TLS checks are disabled. No packages are installed.")
    description = (heading + "\nRelease: " + info["codename"] +
                   "\nAll configured sources: signed index refresh succeeded.\nFiles:\n" +
                   "\n".join(c["source"]["path"] for c in changes) +
                   "\nRelease, components, Signed-By and SSH settings are unchanged.\nBackup: " + str(backup))
    return {"ok": True, "id": identifier, "token": digest(raw), "description": description,
            "backup": str(backup)}

def apply_plan(request, info):
    identifier = request.get("id", "")
    if not re.fullmatch(r"[a-f0-9]{32}", identifier):
        fail("Invalid repair identifier.")
    job = ROOT / ("mirror-" + identifier)
    protected(job, True)
    manifest_path = job / "manifest.json"
    protected(manifest_path)
    raw = manifest_path.read_bytes()
    if digest(raw) != request.get("token", ""):
        fail("The repair confirmation does not match the saved plan.")
    manifest = json.loads(raw)
    if manifest["os"] != info or not 0 <= time.time() - manifest["created"] <= 900:
        fail("The OS changed or the repair plan expired. Check the mirror again.")
    current = sources_snapshot()
    if [(s["path"], s["sha256"], s["mode"], s["uid"], s["gid"]) for s in current] != [
            (s["path"], s["sha256"], s["mode"], s["uid"], s["gid"]) for s in manifest["snapshot"]]:
        fail("Repository configuration changed after the mirror check.")
    changed = []
    try:
        for change in manifest["changes"]:
            source = change["source"]
            path = pathlib.Path(source["path"])
            protected(path)
            if digest(path.read_bytes()) != source["sha256"]:
                fail("A source changed immediately before replacement.")
            atomic_write(path, base64.b64decode(change["after64"]), source)
            changed.append(change)
        run_update(job)
    except BaseException as error:
        conflicts = []
        for change in reversed(changed):
            source = change["source"]
            path = pathlib.Path(source["path"])
            try:
                protected(path)
                if digest(path.read_bytes()) != change["afterhash"]:
                    conflicts.append(str(path))
                    continue
                atomic_write(path, source["text"].encode("utf-8"), source)
            except BaseException:
                conflicts.append(str(path))
        suffix = ("\nConcurrent changes prevented restoring: " + ", ".join(conflicts)) if conflicts else "\nOriginal sources restored."
        fail(str(error) + suffix + "\nBackup: " + str(job / "backup"))
    action = "Obsolete bullseye-backports entries disabled" if manifest.get("kind") == "disable-obsolete" else "Mirror changed"
    if manifest.get("kind") == "archive-security":
        action = "Debian 11 bullseye-security moved to its official HTTPS archive (historical packages, not renewed security support)"
    return {"ok": True, "description": action + "; signed package indexes refreshed. Backup: " + str(job / "backup")}

def main():
    if os.geteuid() != 0:
        fail("Root administrative access is required.")
    if len(sys.argv) != 3 or sys.argv[1] not in ("inspect", "plan", "apply"):
        fail("Invalid repair command.")
    request = json.loads(base64.b64decode(sys.argv[2], validate=True))
    info = system_info()
    lock_fd = ensure_root()
    try:
        if sys.argv[1] == "apply":
            return apply_plan(request, info)
        snapshot = sources_snapshot()
        return inventory(info, snapshot) if sys.argv[1] == "inspect" else build_plan(request, info, snapshot)
    finally:
        os.close(lock_fd)

try:
    response = main()
except Exception as error:
    response = {"ok": False, "error": str(error)}
print(PREFIX + base64.b64encode(json.dumps(response, ensure_ascii=True).encode("utf-8")).decode("ascii"))
