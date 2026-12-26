#!/usr/bin/python3 -I
"""
macOS Security Baseline: audit, remediation and rollback.

Based on selected Level 1 recommendations of the CIS Apple macOS 27 Golden Gate
Benchmark v1.0.0. See Readme.md, Design.md and SecurityBaselineSettings.html.

  /usr/bin/python3 -I baseline.py audit          read-only audit (sudo for all checks)
  sudo /usr/bin/python3 -I baseline.py remediate fix settings, record originals first
  sudo /usr/bin/python3 -I baseline.py analyze   recorded settings: original -> now
  sudo /usr/bin/python3 -I baseline.py rollback  restore the recorded originals
  /usr/bin/python3 -I baseline.py help

Only the Python standard library is used. The code must stay compatible with
Python 3.9, the version that comes with the Xcode Command Line Tools.
This file must stay pure ASCII.
"""

import base64
import datetime
try:
    import fcntl
    import pwd
except ImportError:   # not macOS; main() refuses to run there (export-profile excepted)
    fcntl = pwd = None
import hashlib
import json
import os
import plistlib
import re
import socket
import stat
import subprocess
import sys
import tempfile
import uuid

VERSION = "1.0.0"
BENCHMARK = "CIS Apple macOS 27 Golden Gate Benchmark v1.0.0"
BENCHMARK_MAJOR = 27

STATE_DIR = "/var/db/SecurityBaseline"
STATE_FILE = STATE_DIR + "/state.json"
LOCK_FILE = STATE_DIR + "/SecurityBaseline.lock"
ROOT_LOG_DIR = "/var/log/SecurityBaseline"
LOG_NAME = "SecurityAudit.log"
STATE_FORMAT = "SecurityBaseline-macOS"
STATE_VERSION = 1

SUDOERS_FILE = "/etc/sudoers.d/10_securitybaseline"   # no dot: sudo skips names with a dot
SUDOERS_HEADER = ("# Written by SecurityBaseline (baseline.py remediate), CIS 5.4, 5.5 and 5.11.\n"
                  "# baseline.py rollback removes this file again.\n")
AUDIT_CONTROL = "/etc/security/audit_control"
AUDIT_CONTROL_EXAMPLE = "/etc/security/audit_control.example"
AUDITD_PLIST = "/System/Library/LaunchDaemons/com.apple.auditd.plist"
ASL_INSTALL = "/etc/asl/com.apple.install"
NFS_EXPORTS = "/etc/exports"
NAT_PLIST = "/Library/Preferences/SystemConfiguration/com.apple.nat"

# Every tool is called by its absolute path, never through PATH.
DEFAULTS = "/usr/bin/defaults"
LAUNCHCTL = "/bin/launchctl"
SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"
SYSTEMSETUP = "/usr/sbin/systemsetup"
CUPSCTL = "/usr/sbin/cupsctl"
PMSET = "/usr/bin/pmset"
SPCTL = "/usr/sbin/spctl"
FDESETUP = "/usr/bin/fdesetup"
CSRUTIL = "/usr/bin/csrutil"
NVRAM = "/usr/sbin/nvram"
SYSADMINCTL = "/usr/sbin/sysadminctl"
DSCL = "/usr/bin/dscl"
SECURITY = "/usr/bin/security"
PWPOLICY = "/usr/bin/pwpolicy"
DISKUTIL = "/usr/sbin/diskutil"
SUDO = "/usr/bin/sudo"
VISUDO = "/usr/sbin/visudo"
XPROTECT = "/usr/bin/xprotect"
NFSD = "/sbin/nfsd"
PROFILES = "/usr/bin/profiles"
SW_VERS = "/usr/bin/sw_vers"
OPEN = "/usr/bin/open"
SYSCTL = "/usr/sbin/sysctl"
PS = "/bin/ps"

PASS, FAIL, UNKNOWN, NEEDS_ROOT, NA = "PASS", "FAIL", "UNKNOWN", "NEEDS ROOT", "N/A"
USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,254}\Z")
RUN_HINT = "sudo /usr/bin/python3 -I baseline.py"


class CheckError(Exception):
    """The state could not be read or changed."""


class NeedsRoot(Exception):
    """The check needs root to run."""


class NotRemediable(Exception):
    """The remediation is skipped on purpose; the message says why."""


class Gone(Exception):
    """The user, file or folder a recorded setting belongs to no longer exists."""


class PendingApproval(Exception):
    """The change waits for the user to approve the configuration profile in System Settings."""


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

class Cmd(object):
    def __init__(self, rc, out, err):
        self.rc = rc
        self.out = out
        self.err = err

    @property
    def stdout(self):
        return self.out.decode("utf-8", "replace")

    @property
    def text(self):
        return (self.out + b"\n" + self.err).decode("utf-8", "replace")


def run(argv, stdin=None, timeout=180):
    """Runs a tool without a shell, with a fixed PATH and locale, from /."""
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C"}
    try:
        env["HOME"] = pwd.getpwuid(os.geteuid()).pw_dir
    except KeyError:
        env["HOME"] = "/var/empty"
    kwargs = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                           cwd="/", timeout=timeout, **kwargs)
        return Cmd(p.returncode, p.stdout, p.stderr)
    except FileNotFoundError:
        return Cmd(127, b"", ("%s: not found" % argv[0]).encode())
    except subprocess.TimeoutExpired:
        return Cmd(124, b"", ("%s: timed out" % argv[0]).encode())


def clean(value, limit=60):
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()
    return s if len(s) <= limit else s[:limit - 3] + "..."


def show(v):
    if v is None:
        return "(none)"
    if isinstance(v, bool):
        return "true" if v else "false"
    return clean(v)


def is_true(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        return v == 1
    return isinstance(v, str) and v.strip().lower() in ("1", "true", "yes")


def is_false(v):
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return v == 0
    return isinstance(v, str) and v.strip().lower() in ("0", "false", "no")


def as_int(v):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    if isinstance(v, float) and v == int(v):
        return int(v)
    if isinstance(v, str) and re.match(r"\s*-?\d+\s*\Z", v):
        return int(v)
    return None


def parse_plist(data, what):
    try:
        return plistlib.loads(data)
    except Exception:
        raise CheckError("could not parse the output of %s" % what)


def now_iso():
    return datetime.datetime.now().replace(microsecond=0).isoformat()


def path_issue(path):
    """Returns why a path could be changed by someone other than root, or None."""
    p = os.path.realpath(path)
    while True:
        try:
            st = os.stat(p)
        except OSError as e:
            return "cannot check %s: %s" % (p, e)
        if st.st_uid != 0:
            return "%s is owned by uid %d, not by root" % (p, st.st_uid)
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return "%s is writable by its group or by everyone" % p
        parent = os.path.dirname(p)
        if parent == p:
            return None
        p = parent


def real_target(path):
    """Resolves symbolic links in the folder part (for example /etc), not in the name."""
    return os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))


class Context(object):
    def __init__(self):
        self.is_root = os.geteuid() == 0
        self.current_user = pwd.getpwuid(os.getuid()).pw_name
        self.cache = {}
        self.static = {}
        self.restart_notes = []
        self.note_profile = None
        self.mode = None

    def cached(self, key, fn):
        if key not in self.cache:
            self.cache[key] = fn()
        return self.cache[key]

    def once(self, key, fn):
        if key not in self.static:
            self.static[key] = fn()
        return self.static[key]

    def invalidate(self):
        self.cache.clear()

    def note_restart(self, text):
        if text not in self.restart_notes:
            self.restart_notes.append(text)


def macos_version(ctx):
    def load():
        r = run([SW_VERS, "-productVersion"])
        v = r.stdout.strip()
        parts = [int(x) for x in re.findall(r"\d+", v)]
        return v, (parts[0] if parts else 0)
    return ctx.once("macos", load)


def apple_silicon(ctx):
    def load():
        r = run([SYSCTL, "-n", "hw.optional.arm64"])
        return r.rc == 0 and r.stdout.strip() == "1"
    return ctx.once("arm64", load)


def processes(ctx):
    def load():
        r = run([PS, "-axo", "pid=,ppid=,comm="])
        procs = {}
        for line in r.stdout.splitlines():
            m = re.match(r"\s*(\d+)\s+(\d+)\s+(.*)$", line)
            if m:
                procs[int(m.group(1))] = (int(m.group(2)), m.group(3).strip())
        return procs
    return ctx.once("ps", load)


def process_running(ctx, name):
    return any(os.path.basename(comm) == name for _, comm in processes(ctx).values())


def running_over_ssh(ctx):
    procs = processes(ctx)
    pid = os.getpid()
    for _ in range(64):
        entry = procs.get(pid)
        if not entry:
            return False
        ppid, comm = entry
        if os.path.basename(comm).startswith("sshd"):
            return True
        if ppid in (0, 1, pid):
            return False
        pid = ppid
    return False


class User(object):
    def __init__(self, name, uid, home):
        self.name = name
        self.uid = uid
        self.home = home


def local_users(ctx):
    """Local accounts with a UID of 501 or more and a home folder in /Users."""
    def load():
        r = run([DSCL, "-plist", ".", "-readall", "/Users", "RecordName", "UniqueID", "NFSHomeDirectory"])
        if r.rc != 0:
            raise CheckError("could not list the local users: %s" % clean(r.text, 120))
        records = parse_plist(r.out, "dscl -readall /Users")
        if isinstance(records, dict):
            records = [records]
        users = []
        for rec in records:
            if not isinstance(rec, dict):
                continue
            names = rec.get("dsAttrTypeStandard:RecordName") or []
            uids = rec.get("dsAttrTypeStandard:UniqueID") or []
            homes = rec.get("dsAttrTypeStandard:NFSHomeDirectory") or []
            if not names or not uids or not homes:
                continue
            name, uid, home = names[0], as_int(uids[0]), homes[0]
            if uid is None or uid < 501 or name.startswith("_") or not USER_RE.match(name):
                continue
            if not home.startswith("/Users/") or not os.path.isdir(home):
                continue
            users.append(User(name, uid, home))
        return sorted(users, key=lambda u: u.name)
    return ctx.once("users", load)


def user_exists(name):
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def as_user(ctx, user, argv):
    """Runs a per-user command as that user (sudo -u when running as root)."""
    if user is None:
        return argv
    if not ctx.is_root:
        if user == ctx.current_user:
            return argv
        raise NeedsRoot()
    return [SUDO, "-n", "-H", "-u", user, "--"] + argv


# --------------------------------------------------------------------------
# Reading preferences
# --------------------------------------------------------------------------

def defaults_domain(ctx, domain, user=None, current_host=False):
    """All values of a preferences domain, read through cfprefsd (defaults export)."""
    def load():
        if domain.startswith("/") and not os.path.exists(domain + ".plist"):
            return {}
        argv = [DEFAULTS] + (["-currentHost"] if current_host else []) + ["export", domain, "-"]
        r = run(as_user(ctx, user, argv))
        if r.rc != 0:
            if domain.startswith("/") and ctx.is_root:
                try:
                    with open(domain + ".plist", "rb") as f:
                        data = plistlib.load(f)
                    return data if isinstance(data, dict) else {}
                except Exception:
                    pass
            raise CheckError("could not read %s: %s" % (domain, clean(r.text, 120)))
        if not r.out.strip():
            return {}
        data = parse_plist(r.out, "defaults export " + domain)
        if not isinstance(data, dict):
            raise CheckError("unexpected content in %s" % domain)
        return data
    return ctx.cached(("defaults", domain, user, current_host), load)


def defaults_write_argv(domain, key, value, current_host):
    base = [DEFAULTS] + (["-currentHost"] if current_host else [])
    if value is None:
        return base + ["delete", domain, key]
    if isinstance(value, bool):
        return base + ["write", domain, key, "-bool", "true" if value else "false"]
    if isinstance(value, int):
        return base + ["write", domain, key, "-int", str(value)]
    if isinstance(value, float):
        return base + ["write", domain, key, "-float", repr(value)]
    if isinstance(value, str):
        return base + ["write", domain, key, "-string", value]
    raise CheckError("cannot write a value of type %s" % type(value).__name__)


def managed(ctx, domain):
    """Values that a configuration profile sets for the whole computer."""
    def load():
        path = os.path.join("/Library/Managed Preferences", domain + ".plist")
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return {}
        except OSError as e:
            raise CheckError("cannot read %s: %s" % (path, e))
        if not stat.S_ISREG(st.st_mode):
            return {}
        try:
            with open(path, "rb") as f:
                data = plistlib.load(f)
        except PermissionError:
            if not ctx.is_root:
                raise NeedsRoot()
            raise CheckError("cannot read %s" % path)
        except Exception:
            raise CheckError("cannot parse %s" % path)
        return data if isinstance(data, dict) else {}
    return ctx.cached(("managed", domain), load)


def effective_pref(ctx, domain, key):
    """A profile value wins over the value in /Library/Preferences, as in macOS."""
    m = managed(ctx, domain)
    if key in m:
        return m[key], "configuration profile"
    return defaults_domain(ctx, "/Library/Preferences/" + domain).get(key), "/Library/Preferences/" + domain


# --------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------

def read_file_state(path, limit=1024 * 1024):
    target = real_target(path)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return {"exists": False}
    if not stat.S_ISREG(st.st_mode):
        raise CheckError("%s is not a regular file" % path)
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    except PermissionError:
        raise NeedsRoot()
    with os.fdopen(fd, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise CheckError("%s is larger than expected" % path)
    return {"exists": True, "data": base64.b64encode(data).decode("ascii"),
            "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}


def file_text(state):
    if not state.get("exists"):
        return None
    return base64.b64decode(state["data"]).decode("utf-8", "replace")


def write_file_atomic(path, data, mode, uid, gid, validate=None):
    """Writes a file in a root-only folder through a temporary file and a rename."""
    target = real_target(path)
    parent = os.path.dirname(target)
    issue = path_issue(parent)
    if issue:
        raise CheckError("refusing to write %s: %s" % (path, issue))
    if os.path.lexists(target) and not stat.S_ISREG(os.lstat(target).st_mode):
        raise CheckError("%s is not a regular file" % path)
    fd, tmp = tempfile.mkstemp(prefix=".securitybaseline-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fchown(f.fileno(), uid, gid)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        if validate:
            validate(tmp)
        os.replace(tmp, target)
        tmp = None
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def delete_file(path):
    target = real_target(path)
    if not os.path.lexists(target):
        return
    if not stat.S_ISREG(os.lstat(target).st_mode):
        raise CheckError("%s is not a regular file" % path)
    issue = path_issue(os.path.dirname(target))
    if issue:
        raise CheckError("refusing to delete %s: %s" % (path, issue))
    os.unlink(target)


def validate_sudoers(tmp):
    r = run([VISUDO, "-c", "-q", "-f", tmp])
    if r.rc != 0:
        raise CheckError("visudo rejected the new sudoers file, nothing was changed: %s" % clean(r.text, 160))


def ensure_root_dir(path):
    issue = path_issue(os.path.dirname(path))
    if issue:
        raise CheckError("unsafe parent folder for %s: %s" % (path, issue))
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        raise CheckError("%s is not a folder owned by root" % path)
    if stat.S_IMODE(st.st_mode) != 0o700:
        os.chmod(path, 0o700)


# --------------------------------------------------------------------------
# Settings: something that can be read, recorded, changed and restored
# --------------------------------------------------------------------------

REQUIRED = object()
NoneType = type(None)
SETTING_TYPES = {}


def setting_type(cls):
    SETTING_TYPES[cls.kind] = cls
    return cls


class Setting(object):
    kind = ""
    FIELDS = ()   # (name, allowed types, default)

    def __init__(self, **params):
        self.p = {}
        for name, types, default in self.FIELDS:
            value = params.pop(name, default)
            if value is REQUIRED or not isinstance(value, types):
                raise ValueError("bad parameter %s for %s" % (name, self.kind))
            self.p[name] = value
        if params:
            raise ValueError("unknown parameters for %s: %s" % (self.kind, ", ".join(sorted(params))))
        user = self.p.get("user")
        if user is not None and not USER_RE.match(user):
            raise ValueError("bad user name")

    @property
    def key(self):
        return self.kind + ":" + json.dumps(self.p, sort_keys=True)

    def label(self):
        return self.kind

    def read(self, ctx):
        raise NotImplementedError

    def write(self, ctx, value):
        raise NotImplementedError

    def same(self, a, b):
        return a == b

    def needs_change(self, current, target):
        return not self.same(current, target)

    def show(self, v):
        return show(v)


def make_setting(kind, params):
    cls = SETTING_TYPES.get(kind)
    if cls is None or not isinstance(params, dict):
        raise ValueError("unknown setting kind %r" % (kind,))
    return cls(**params)


@setting_type
class DefaultsValue(Setting):
    kind = "defaults"
    FIELDS = (("domain", str, REQUIRED), ("key", str, REQUIRED),
              ("user", (str, NoneType), None), ("current_host", bool, False))

    def label(self):
        who = "user %s: " % self.p["user"] if self.p["user"] else ""
        host = "-currentHost " if self.p["current_host"] else ""
        return "%sdefaults %s%s %s" % (who, host, self.p["domain"], self.p["key"])

    def read(self, ctx):
        if self.p["user"] and not user_exists(self.p["user"]):
            raise Gone("user %s no longer exists" % self.p["user"])
        v = defaults_domain(ctx, self.p["domain"], self.p["user"], self.p["current_host"]).get(self.p["key"])
        if v is not None and not isinstance(v, (bool, int, float, str)):
            raise CheckError("%s has a value of type %s, which this script does not change"
                             % (self.p["key"], type(v).__name__))
        return v

    def write(self, ctx, value):
        argv = defaults_write_argv(self.p["domain"], self.p["key"], value, self.p["current_host"])
        r = run(as_user(ctx, self.p["user"], argv))
        ctx.invalidate()
        if r.rc != 0 and not (value is None and "does not exist" in r.text):
            raise CheckError("defaults failed: %s" % clean(r.text, 160))


@setting_type
class DefaultsDictEntry(Setting):
    """One entry inside a dictionary value; a missing entry counts as 0."""
    kind = "defaults-dict-entry"
    FIELDS = (("domain", str, REQUIRED), ("key", str, REQUIRED), ("subkey", str, REQUIRED))

    def label(self):
        return "defaults %s %s:%s" % (self.p["domain"], self.p["key"], self.p["subkey"])

    def read(self, ctx):
        d = defaults_domain(ctx, self.p["domain"]).get(self.p["key"])
        if d is None:
            return None
        if not isinstance(d, dict):
            raise CheckError("%s is not a dictionary" % self.p["key"])
        v = d.get(self.p["subkey"])
        if v is not None and not isinstance(v, (bool, int)):
            raise CheckError("%s has an unexpected type" % self.p["subkey"])
        return v

    def write(self, ctx, value):
        value = 0 if value is None else int(value)
        r = run([DEFAULTS, "write", self.p["domain"], self.p["key"], "-dict-add", self.p["subkey"],
                 "-int", str(value)])
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("defaults failed: %s" % clean(r.text, 160))

    def same(self, a, b):
        return int(a or 0) == int(b or 0)


def launchd_overrides(ctx):
    def load():
        r = run([LAUNCHCTL, "print-disabled", "system"])
        if r.rc != 0:
            raise CheckError("launchctl print-disabled failed: %s" % clean(r.text, 120))
        result = {}
        for m in re.finditer(r'"([^"]+)"\s*=>\s*(\w+)', r.stdout):
            result[m.group(1)] = m.group(2).lower() in ("disabled", "true")
        return result
    return ctx.cached("launchd-overrides", load)


def launchd_loaded(ctx, label):
    def load():
        r = run([LAUNCHCTL, "print", "system/" + label])
        if r.rc == 0:
            return True
        if r.rc == 113 or "could not find service" in r.text.lower():
            return False
        raise CheckError("launchctl print system/%s failed: %s" % (label, clean(r.text, 120)))
    return ctx.cached(("launchd-loaded", label), load)


def plist_default_disabled(path):
    try:
        with open(path, "rb") as f:
            data = plistlib.load(f)
    except FileNotFoundError:
        return True
    except Exception as e:
        raise CheckError("cannot read %s: %s" % (path, e))
    return is_true(data.get("Disabled", False)) if isinstance(data, dict) else False


@setting_type
class LaunchdService(Setting):
    """A system launchd job: disabled flag (override or plist default) and loaded state."""
    kind = "launchd"
    FIELDS = (("label", str, REQUIRED), ("plist", str, REQUIRED))

    def label(self):
        return "launchd service system/%s" % self.p["label"]

    def read(self, ctx):
        name = self.p["label"]
        overrides = launchd_overrides(ctx)
        disabled = overrides[name] if name in overrides else plist_default_disabled(self.p["plist"])
        return {"disabled": bool(disabled), "loaded": launchd_loaded(ctx, name)}

    def write(self, ctx, value):
        if not isinstance(value, dict) or not isinstance(value.get("disabled"), bool):
            raise CheckError("bad recorded value")
        name = self.p["label"]
        target = "system/" + name
        current = self.read(ctx)
        r = run([LAUNCHCTL, "disable" if value["disabled"] else "enable", target])
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("launchctl %s %s failed: %s" % ("disable" if value["disabled"] else "enable",
                                                             target, clean(r.text, 120)))
        want_loaded = bool(value.get("loaded")) and not value["disabled"]
        if current["loaded"] and not want_loaded:
            run([LAUNCHCTL, "bootout", target])
        elif want_loaded and not current["loaded"] and os.path.exists(self.p["plist"]):
            run([LAUNCHCTL, "bootstrap", "system", self.p["plist"]])
        ctx.invalidate()
        if launchd_loaded(ctx, name) != want_loaded:
            ctx.note_restart("%s is now %s; a restart finishes the change" %
                             (name, "disabled" if value["disabled"] else "enabled"))

    def same(self, a, b):
        return isinstance(a, dict) and isinstance(b, dict) and a.get("disabled") == b.get("disabled")

    def needs_change(self, current, target):
        return current != target

    def show(self, v):
        if not isinstance(v, dict):
            return show(v)
        return "%s, %s" % ("disabled" if v.get("disabled") else "enabled",
                           "loaded" if v.get("loaded") else "not loaded")


@setting_type
class FirewallState(Setting):
    """Application firewall: 0 off, 1 on, 2 on and block all incoming connections."""
    kind = "firewall"

    def label(self):
        return "Application firewall state"

    def read(self, ctx):
        def load():
            r = run([SOCKETFILTERFW, "--getglobalstate"])
            m = re.search(r"State\s*=\s*(\d)", r.text)
            if m:
                return int(m.group(1))
            t = r.text.lower()
            if re.search(r"\b(disabled|off)\b", t):
                return 0
            if re.search(r"\b(enabled|on)\b", t):
                return 1
            raise CheckError("unexpected socketfilterfw output: %s" % clean(r.text, 120))
        return ctx.cached("firewall", load)

    def write(self, ctx, value):
        value = as_int(value)
        if value not in (0, 1, 2):
            raise CheckError("bad recorded value")
        r = run([SOCKETFILTERFW, "--setglobalstate", "off" if value == 0 else "on"])
        if r.rc == 0 and value in (1, 2):
            r = run([SOCKETFILTERFW, "--setblockall", "on" if value == 2 else "off"])
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("socketfilterfw failed: %s" % clean(r.text, 120))

    def show(self, v):
        return {0: "off", 1: "on", 2: "on (block all)"}.get(v, show(v))


@setting_type
class FirewallStealth(Setting):
    kind = "firewall-stealth"

    def label(self):
        return "Firewall stealth mode"

    def read(self, ctx):
        def load():
            r = run([SOCKETFILTERFW, "--getstealthmode"])
            t = r.text.lower()
            if re.search(r"\b(disabled|off)\b", t):
                return False
            if re.search(r"\b(enabled|on)\b", t):
                return True
            raise CheckError("unexpected socketfilterfw output: %s" % clean(r.text, 120))
        return ctx.cached("stealth", load)

    def write(self, ctx, value):
        r = run([SOCKETFILTERFW, "--setstealthmode", "on" if value else "off"])
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("socketfilterfw failed: %s" % clean(r.text, 120))


@setting_type
class PrinterSharing(Setting):
    kind = "cups-share-printers"

    def label(self):
        return "Printer Sharing (cupsctl _share_printers)"

    def read(self, ctx):
        r = run([CUPSCTL])
        m = re.search(r"^_share_printers=(\d)", r.stdout, re.M)
        if r.rc != 0 or not m:
            raise CheckError("could not read the CUPS settings: %s" % clean(r.text, 120))
        return m.group(1) == "1"

    def write(self, ctx, value):
        r = run([CUPSCTL, "--share-printers" if value else "--no-share-printers"])
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("cupsctl failed: %s" % clean(r.text, 120))


@setting_type
class NetworkTime(Setting):
    kind = "network-time"

    def label(self):
        return "Set time and date automatically"

    def read(self, ctx):
        r = run([SYSTEMSETUP, "-getusingnetworktime"])
        m = re.search(r"Network Time:\s*(On|Off)", r.text, re.I)
        if not m:
            raise CheckError("could not read the network time setting: %s" % clean(r.text, 120))
        return m.group(1).lower() == "on"

    def write(self, ctx, value):
        r = run([SYSTEMSETUP, "-setusingnetworktime", "on" if value else "off"])
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("systemsetup failed: %s" % clean(r.text, 120))


@setting_type
class SmbGuestAccess(Setting):
    kind = "smb-guest"

    def label(self):
        return "SMB guest access to shared folders"

    def read(self, ctx):
        r = run([SYSADMINCTL, "-smbGuestAccess", "status"])
        m = re.search(r"SMB guest access (enabled|disabled)", r.text, re.I)
        if not m:
            raise CheckError("could not read SMB guest access: %s" % clean(r.text, 120))
        return m.group(1).lower() == "enabled"

    def write(self, ctx, value):
        r = run([SYSADMINCTL, "-smbGuestAccess", "on" if value else "off"])
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("sysadminctl failed: %s" % clean(r.text, 120))


@setting_type
class NfsService(Setting):
    kind = "nfsd"

    def label(self):
        return "NFS server service (nfsd)"

    def read(self, ctx):
        r = run([NFSD, "status"])
        m = re.search(r"nfsd service is (enabled|disabled)", r.text, re.I)
        if not m:
            raise CheckError("could not read the NFS server state: %s" % clean(r.text, 120))
        return m.group(1).lower() == "enabled"

    def write(self, ctx, value):
        r = run([NFSD, "enable" if value else "disable"])
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("nfsd failed: %s" % clean(r.text, 120))

    def show(self, v):
        return "enabled" if v else "disabled"


def pmset_custom(ctx):
    def load():
        r = run([PMSET, "-g", "custom"])
        if r.rc != 0:
            raise CheckError("pmset -g custom failed: %s" % clean(r.text, 120))
        sections, current = {}, None
        for line in r.stdout.splitlines():
            m = re.match(r"^(\S.* Power):\s*$", line)
            if m:
                current = sections.setdefault(m.group(1), {})
                continue
            m = re.match(r"^\s+(\S+)\s+(-?\d+)", line)
            if m and current is not None:
                current[m.group(1)] = int(m.group(2))
        return sections
    return ctx.cached("pmset", load)


PMSET_FLAGS = {"AC Power": "-c", "Battery Power": "-b", "UPS Power": "-u"}


@setting_type
class PmsetValue(Setting):
    kind = "pmset"
    FIELDS = (("name", str, REQUIRED),)

    def label(self):
        return "pmset %s" % self.p["name"]

    def read(self, ctx):
        return {src: vals[self.p["name"]] for src, vals in pmset_custom(ctx).items() if self.p["name"] in vals}

    def write(self, ctx, value):
        if not isinstance(value, dict):
            raise CheckError("bad recorded value")
        for src, v in value.items():
            flag = PMSET_FLAGS.get(src)
            if flag is None or as_int(v) is None:
                continue
            r = run([PMSET, flag, self.p["name"], str(as_int(v))])
            if r.rc != 0:
                ctx.invalidate()
                raise CheckError("pmset failed: %s" % clean(r.text, 120))
        ctx.invalidate()

    def show(self, v):
        if not isinstance(v, dict) or not v:
            return show(v or None)
        return ", ".join("%s %s" % (src.split()[0], val) for src, val in sorted(v.items()))


AUTHDB_VOLATILE = ("modified", "created", "version")


def authdb_dict(xml):
    d = parse_plist(xml.encode("utf-8"), "security authorizationdb read")
    if not isinstance(d, dict):
        raise CheckError("unexpected authorization rule")
    return d


@setting_type
class AuthorizationRight(Setting):
    kind = "authdb"
    FIELDS = (("right", str, REQUIRED),)

    def __init__(self, **params):
        Setting.__init__(self, **params)
        if not re.match(r"[a-z0-9._-]+\Z", self.p["right"]):
            raise ValueError("bad right name")

    def label(self):
        return "authorizationdb %s" % self.p["right"]

    def read(self, ctx):
        r = run([SECURITY, "-q", "authorizationdb", "read", self.p["right"]])
        if r.rc != 0 or not r.out.strip():
            raise CheckError("could not read the right %s: %s" % (self.p["right"], clean(r.text, 120)))
        xml = r.out.decode("utf-8", "replace")
        authdb_dict(xml)
        return xml

    def write(self, ctx, value):
        authdb_dict(value)
        r = run([SECURITY, "-q", "authorizationdb", "write", self.p["right"]], stdin=value.encode("utf-8"))
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("security authorizationdb write failed: %s" % clean(r.text, 120))

    def same(self, a, b):
        try:
            da, db = authdb_dict(a), authdb_dict(b)
        except CheckError:
            return False
        for k in AUTHDB_VOLATILE:
            da.pop(k, None)
            db.pop(k, None)
        return da == db

    def show(self, v):
        try:
            d = authdb_dict(v)
        except CheckError:
            return "(unreadable)"
        return clean("class=%s group=%s shared=%s authenticate-user=%s session-owner=%s" % (
            d.get("class"), d.get("group"), show(d.get("shared")), show(d.get("authenticate-user")),
            show(d.get("session-owner"))), 100)


def pw_summary(xml):
    res = {"lockout": None, "reset_seconds": None, "minlen": None, "history": None, "maxage_days": None}
    if not xml:
        return res
    d = parse_plist(xml.encode("utf-8"), "pwpolicy -getaccountpolicies")
    if not isinstance(d, dict):
        return res
    for policies in d.values():
        if not isinstance(policies, list):
            continue
        for pol in policies:
            if not isinstance(pol, dict):
                continue
            params = pol.get("policyParameters") or {}
            content = str(pol.get("policyContent") or "")
            for k, v in (params.items() if isinstance(params, dict) else []):
                iv = as_int(v)
                if iv is None:
                    continue
                if k == "policyAttributeMaximumFailedAuthentications":
                    res["lockout"] = iv
                elif k == "autoEnableInSeconds":
                    res["reset_seconds"] = iv
                elif k == "policyAttributePasswordHistoryDepth":
                    res["history"] = iv
                elif k in ("policyAttributeExpiresEveryNDays", "policyAttributeDaysUntilExpiration"):
                    res["maxage_days"] = iv if res["maxage_days"] is None else min(res["maxage_days"], iv)
                elif k == "minimumLength":
                    res["minlen"] = max(res["minlen"] or 0, iv)
            m = re.search(r"matches\s+'\.\{(\d+),", content)
            if m:
                res["minlen"] = max(res["minlen"] or 0, int(m.group(1)))
    return res


def pw_normalized(xml):
    if not xml:
        return {}
    d = parse_plist(xml.encode("utf-8"), "pwpolicy")
    if not isinstance(d, dict):
        return {}
    return {k: v for k, v in d.items() if v}


@setting_type
class PasswordPolicy(Setting):
    """The complete local account policy (pwpolicy), restored as a whole."""
    kind = "pwpolicy"

    def label(self):
        return "Local password and lockout policy (pwpolicy)"

    def read(self, ctx):
        def load():
            r = run([PWPOLICY, "-getaccountpolicies"])
            i = r.out.find(b"<?xml")
            if i < 0:
                i = r.out.find(b"<plist")
            if i >= 0:
                xml = r.out[i:].decode("utf-8", "replace")
                pw_normalized(xml)
                return xml
            if r.rc == 0 or "no account policies" in r.text.lower():
                return ""
            raise CheckError("could not read the password policy: %s" % clean(r.text, 120))
        return ctx.cached("pwpolicy", load)

    def write(self, ctx, value):
        if isinstance(value, dict):
            spec = value.get("globalpolicy", "")
            if not re.match(r"[A-Za-z]+=\d+( [A-Za-z]+=\d+)*\Z", spec):
                raise CheckError("bad password policy")
            r = run([PWPOLICY, "-n", "/Local/Default", "-setglobalpolicy", spec])
        elif value == "":
            r = run([PWPOLICY, "-clearaccountpolicies"])
        else:
            pw_normalized(value)
            fd, tmp = tempfile.mkstemp(prefix=".pwpolicy-", suffix=".plist", dir=STATE_DIR)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(value.encode("utf-8"))
                r = run([PWPOLICY, "-setaccountpolicies", tmp])
            finally:
                os.unlink(tmp)
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("pwpolicy failed: %s" % clean(r.text, 160))

    def same(self, a, b):
        if not isinstance(a, str) or not isinstance(b, str):
            return False
        try:
            return pw_normalized(a) == pw_normalized(b)
        except CheckError:
            return False

    def needs_change(self, current, target):
        return isinstance(target, dict) or not self.same(current, target)

    def show(self, v):
        if isinstance(v, dict):
            return clean(v.get("globalpolicy"), 100)
        try:
            s = pw_summary(v)
        except CheckError:
            return "(unreadable)"
        if not v or all(x is None for x in s.values()):
            return "(no policy)"
        return "lockout %s, min length %s, history %s, max age %s days" % (
            show(s["lockout"]), show(s["minlen"]), show(s["history"]), show(s["maxage_days"]))


@setting_type
class UserHint(Setting):
    kind = "user-hint"
    FIELDS = (("user", str, REQUIRED),)

    def label(self):
        return "password hint of user %s" % self.p["user"]

    def read(self, ctx):
        r = run([DSCL, "-plist", ".", "-read", "/Users/" + self.p["user"], "hint"])
        if r.rc != 0:
            t = r.text
            if "No such key" in t:
                return None
            if "eDSRecordNotFound" in t or "Invalid Path" in t or "not found" in t.lower():
                raise Gone("user %s no longer exists" % self.p["user"])
            raise CheckError("dscl failed: %s" % clean(t, 120))
        if not r.out.strip():
            return None
        d = parse_plist(r.out, "dscl -read hint")
        vals = d.get("dsAttrTypeNative:hint") if isinstance(d, dict) else None
        text = "\n".join(str(x) for x in vals) if isinstance(vals, list) else ""
        return text if text.strip() else None

    def write(self, ctx, value):
        path = "/Users/" + self.p["user"]
        if value is None:
            r = run([DSCL, ".", "-delete", path, "hint"])
        else:
            r = run([DSCL, ".", "-create", path, "hint", str(value)])
        ctx.invalidate()
        if r.rc != 0:
            raise CheckError("dscl failed: %s" % clean(r.text, 120))

    def show(self, v):
        return "(none)" if v is None else "(hint set)"


@setting_type
class FileMode(Setting):
    """Mode and owner of an existing file or folder (never follows symbolic links)."""
    kind = "file-mode"
    FIELDS = (("path", str, REQUIRED),)

    def label(self):
        return "permissions of %s" % self.p["path"]

    def read(self, ctx):
        try:
            st = os.lstat(self.p["path"])
        except FileNotFoundError:
            raise Gone("%s no longer exists" % self.p["path"])
        if stat.S_ISLNK(st.st_mode):
            raise CheckError("%s is a symbolic link" % self.p["path"])
        return {"mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                "dev": st.st_dev, "ino": st.st_ino}

    def write(self, ctx, value):
        try:
            fd = os.open(self.p["path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            raise Gone("%s no longer exists" % self.p["path"])
        try:
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) != (value.get("dev"), value.get("ino")):
                raise CheckError("%s was replaced since it was recorded; not changed" % self.p["path"])
            if (st.st_uid, st.st_gid) != (value["uid"], value["gid"]):
                os.fchown(fd, value["uid"], value["gid"])
            os.fchmod(fd, value["mode"])
        finally:
            os.close(fd)

    def same(self, a, b):
        keys = ("mode", "uid", "gid")
        return isinstance(a, dict) and isinstance(b, dict) and all(a.get(k) == b.get(k) for k in keys)

    def show(self, v):
        if not isinstance(v, dict):
            return show(v)
        return "%04o %d:%d" % (v.get("mode", 0), v.get("uid", -1), v.get("gid", -1))


@setting_type
class FileContent(Setting):
    """Content, mode and owner of a file, or that it does not exist."""
    kind = "file-content"
    FIELDS = (("path", str, REQUIRED),)

    def label(self):
        return "file %s" % self.p["path"]

    def read(self, ctx):
        return read_file_state(self.p["path"])

    def write(self, ctx, value):
        if not isinstance(value, dict):
            raise CheckError("bad recorded value")
        if not value.get("exists"):
            delete_file(self.p["path"])
        else:
            validate = validate_sudoers if real_target(self.p["path"]).startswith("/private/etc/sudoers") else None
            write_file_atomic(self.p["path"], base64.b64decode(value["data"]), value["mode"],
                              value["uid"], value["gid"], validate)
        ctx.invalidate()

    def same(self, a, b):
        if not isinstance(a, dict) or not isinstance(b, dict):
            return False
        if not a.get("exists") or not b.get("exists"):
            return bool(a.get("exists")) == bool(b.get("exists"))
        return all(a.get(k) == b.get(k) for k in ("data", "mode", "uid", "gid"))

    def show(self, v):
        if not isinstance(v, dict) or not v.get("exists"):
            return "absent"
        return "present, %d bytes, %04o %d:%d" % (len(base64.b64decode(v["data"])), v["mode"], v["uid"], v["gid"])


def file_target(data_text, mode=0o644, uid=0, gid=0):
    return {"exists": True, "data": base64.b64encode(data_text.encode("utf-8")).decode("ascii"),
            "mode": mode, "uid": uid, "gid": gid}


# --------------------------------------------------------------------------
# Configuration profile (settings that macOS accepts only from a profile)
# --------------------------------------------------------------------------
#
# SecurityBaseline.mobileconfig is generated from PROFILE_CHECKS with
# "baseline.py export-profile <file>". remediate refuses a profile file that
# does not match this table, so the file and the audit cannot drift apart.
# The profile UUID is derived from the content, so a changed table gives a new
# UUID and the audit sees an older installed profile as outdated.

PROFILE_FILE_NAME = "SecurityBaseline.mobileconfig"
PROFILE_ID = "local.securitybaseline.macos"
PROFILE_NAME = "Security Baseline (CIS macOS 27)"
RESTRICTIONS = "com.apple.applicationaccess"   # Restrictions payload
MCX = "com.apple.MCX"                          # FileVault options payload
PREFS = "com.apple.ManagedClient.preferences"  # forced app preferences (Custom Settings)

# (CIS, title, why, [(payload type, preference domain, key, value)])
PROFILE_CHECKS = [
    ("2.3.1.2", "AirPlay Receiver off", "Other devices cannot stream to or control this Mac over AirPlay.",
     [(RESTRICTIONS, RESTRICTIONS, "allowAirPlayIncomingRequests", False)]),
    ("2.6.3.1", "Mac analytics not shared", "Diagnostic and usage data is not sent to Apple automatically.",
     [(PREFS, "com.apple.SubmitDiagInfo", "AutoSubmit", False)]),
    ("2.6.3.2", "Improve Siri and Dictation off", "Siri and dictation recordings are not shared with Apple.",
     [(PREFS, "com.apple.assistant.support", "Siri Data Sharing Opt-In Status", 2)]),
    ("2.6.3.3", "Improve Assistive Voice Features off", "Voice recordings are not shared with Apple.",
     [(PREFS, "com.apple.Accessibility", "AXSAudioDonationSiriImprovementEnabled", False)]),
    ("2.6.3.4", "Share with app developers off", "Crash and usage data is not shared with app developers.",
     [(RESTRICTIONS, RESTRICTIONS, "allowDiagnosticSubmission", False)]),
    ("2.6.4", "Personalized Apple ads off", "Apple does not use your data to target ads.",
     [(RESTRICTIONS, RESTRICTIONS, "allowApplePersonalizedAdvertising", False)]),
    ("2.6.6", "FileVault cannot be turned off", "Malware or another user cannot turn off disk encryption.",
     [(MCX, MCX, "dontAllowFDEDisable", True)]),
    ("2.9.1", "Help Apple Improve Search off", "Search queries are not shared with Apple.",
     [(PREFS, "com.apple.assistant.support", "Search Queries Data Sharing Status", 2)]),
    ("2.18.1", "Dictation on the device only", "Dictated text is not sent to Apple servers.",
     [(RESTRICTIONS, RESTRICTIONS, "forceOnDeviceOnlyDictation", True)]),
    ("6.3.1", "Safari does not open downloaded files", "A downloaded file does not open by itself.",
     [(PREFS, "com.apple.Safari", "AutoOpenSafeDownloads", False)]),
    ("6.3.3", "Safari warns about fraudulent websites", "Safari warns before a known phishing or malware site opens.",
     [(PREFS, "com.apple.Safari", "WarnAboutFraudulentWebsites", True)]),
    ("6.3.4", "Safari prevents cross-site tracking", "Websites cannot follow you across other websites.",
     [(PREFS, "com.apple.Safari", "BlockStoragePolicy", 2),
      (PREFS, "com.apple.Safari", "WebKitPreferences.storageBlockingPolicy", 1),
      (PREFS, "com.apple.Safari", "WebKitStorageBlockingPolicy", 1)]),
    ("6.3.6", "Safari advertising privacy protection", "Ads can measure clicks only without identifying you.",
     [(PREFS, "com.apple.Safari", "WebKitPreferences.privateClickMeasurementEnabled", True)]),
    ("6.3.7", "Safari shows the full website address", "The full address makes look-alike phishing sites easier to spot.",
     [(PREFS, "com.apple.Safari", "ShowFullURLInSmartSearchField", True)]),
    ("6.3.10", "Safari shows the status bar", "Shows where a link really leads before it is clicked.",
     [(PREFS, "com.apple.Safari", "ShowOverlayStatusBar", True)]),
    ("6.4.1", "Terminal secure keyboard entry", "Other apps cannot read what is typed in Terminal, such as passwords.",
     [(PREFS, "com.apple.Terminal", "SecureKeyboardEntry", True)]),
]

PROFILE_NOTES = {
    "2.18.1": "Apple deprecated this key in macOS 26.4 in favour of a setting that only MDM can deliver; "
              "it is kept because CIS still checks it.",
}


def _profile_uuid(name, content=""):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "https://securitybaseline.invalid/%s/%s" % (name, content))).upper()


def profile_dict():
    """The configuration profile as a dictionary, built from PROFILE_CHECKS."""
    restrictions, mcx, prefs = {}, {}, {}
    for _, _, _, items in PROFILE_CHECKS:
        for ptype, domain, key, value in items:
            target = {RESTRICTIONS: restrictions, MCX: mcx}.get(ptype)
            if target is None:
                target = prefs.setdefault(domain, {})
            target[key] = value
    content = json.dumps([restrictions, mcx, prefs], sort_keys=True)
    payloads = []

    def payload(ptype, name, body):
        d = {"PayloadType": ptype, "PayloadVersion": 1, "PayloadDisplayName": name,
             "PayloadIdentifier": "%s.%s" % (PROFILE_ID, ptype),
             "PayloadUUID": _profile_uuid(ptype, content)}
        d.update(body)
        payloads.append(d)

    payload(RESTRICTIONS, "Restrictions", restrictions)
    payload(MCX, "FileVault", mcx)
    payload(PREFS, "Custom Settings", {"PayloadContent": {
        domain: {"Forced": [{"mcx_preference_settings": values}]} for domain, values in prefs.items()}})
    return {"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadScope": "System",
            "PayloadIdentifier": PROFILE_ID, "PayloadUUID": _profile_uuid("profile", content),
            "PayloadDisplayName": PROFILE_NAME, "PayloadOrganization": "SecurityBaseline",
            "PayloadRemovalDisallowed": False,
            "PayloadDescription": ("Settings of the CIS Apple macOS 27 Golden Gate Benchmark v1.0.0 that macOS "
                                   "accepts only from a configuration profile. Written by baseline.py. Remove "
                                   "it in System Settings > General > Device Management to undo all of them."),
            "PayloadContent": payloads}


def profile_bytes():
    return plistlib.dumps(profile_dict(), fmt=plistlib.FMT_XML, sort_keys=True)


def strict_equal(a, b):
    """Equality that also compares types, so True does not equal 1."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(strict_equal(x, y) for x, y in zip(a, b))
    return a == b


def profile_file():
    """Path of the profile next to this script, after checking that it is safe and current."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), PROFILE_FILE_NAME)
    if not os.path.isfile(path) or os.path.islink(path):
        raise CheckError("%s is missing next to baseline.py; copy it there" % PROFILE_FILE_NAME)
    issue = path_issue(path)
    if issue:
        raise CheckError("refusing to use %s: %s" % (path, issue))
    with open(path, "rb") as f:
        data = f.read(1024 * 1024)
    try:
        ok = strict_equal(plistlib.loads(data), profile_dict())
    except Exception:
        ok = False
    if not ok:
        raise CheckError("%s does not match this version of baseline.py; copy both files from the same "
                         "release" % path)
    return path


def console_user():
    """The user signed in at the screen, or None."""
    try:
        uid = os.stat("/dev/console").st_uid
        return None if uid == 0 else pwd.getpwuid(uid)
    except (OSError, KeyError):
        return None


def installed_profile(ctx):
    """ProfileUUID of the installed SecurityBaseline profile (computer level), or None."""
    def load():
        if not ctx.is_root:
            raise NeedsRoot()
        r = run([PROFILES, "show", "-type", "configuration", "-output", "stdout-xml"])
        if r.rc != 0:
            raise CheckError("profiles show failed: %s" % clean(r.text, 120))
        found = []

        def walk(node):
            if isinstance(node, dict):
                if node.get("ProfileIdentifier") == PROFILE_ID:
                    found.append(str(node.get("ProfileUUID") or "?"))
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
        data = r.out.strip()
        if data.startswith(b"<"):
            walk(parse_plist(data, "profiles show"))
        elif data and "no configuration profiles" not in r.text.lower():
            raise CheckError("unexpected output of profiles show: %s" % clean(r.text, 120))
        return found[0] if found else None
    return ctx.cached("installed-profile", load)


@setting_type
class ConfigProfile(Setting):
    """Whether the SecurityBaseline configuration profile is installed.

    Installing needs the user's approval in System Settings, so write(installed) opens the
    profile and raises PendingApproval. Removing works from the command line as root."""
    kind = "configuration-profile"
    FIELDS = (("identifier", str, REQUIRED),)

    def __init__(self, **params):
        Setting.__init__(self, **params)
        if self.p["identifier"] != PROFILE_ID:
            raise ValueError("unknown configuration profile")

    def label(self):
        return "configuration profile %s" % self.p["identifier"]

    def read(self, ctx):
        u = installed_profile(ctx)
        return {"installed": u is not None, "uuid": u}

    def same(self, a, b):
        return bool((a or {}).get("installed")) == bool((b or {}).get("installed"))

    def needs_change(self, current, target):
        return not current.get("installed") or current.get("uuid") != target.get("uuid")

    def show(self, v):
        if not (v or {}).get("installed"):
            return "not installed"
        return "installed" if v.get("uuid") == profile_dict()["PayloadUUID"] else "installed (older version)"

    def write(self, ctx, value):
        ctx.invalidate()
        if not value.get("installed"):
            r = run([PROFILES, "remove", "-identifier", PROFILE_ID])
            if r.rc != 0 and installed_profile(ctx) is not None:
                raise CheckError("profiles remove failed (%s); remove '%s' in System Settings > General > "
                                 "Device Management" % (clean(r.text, 100), PROFILE_NAME))
            ctx.invalidate()
            return
        if ctx.mode == "rollback":
            raise Gone("the profile was installed before the first remediate and has been removed since; "
                       "open %s to install it again" % PROFILE_FILE_NAME)
        path = profile_file()
        if not ctx.static.get("profile-opened"):
            ctx.static["profile-opened"] = True
            user = console_user()
            opened = False
            if user is not None:
                r = run([LAUNCHCTL, "asuser", str(user.pw_uid), SUDO, "-n", "-u", user.pw_name, "--", OPEN, path])
                opened = r.rc == 0
            ctx.note_profile = ("Install the profile: %s, then approve '%s' in System Settings > General > "
                                "Device Management (it asks for an administrator password). Run the audit "
                                "again afterwards." % ("it was opened for you" if opened else
                                                       "double-click %s" % path, PROFILE_NAME))
        raise PendingApproval("waiting for approval of the configuration profile")


def profile_target():
    return {"installed": True, "uuid": profile_dict()["PayloadUUID"]}


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

class Check(object):
    def __init__(self, cis, title, expected, test, plan=None, audit_only=None, needs_root=False,
                 applies=None, why="", note=None):
        self.cis = cis
        self.title = title
        self.expected = expected
        self.test = test
        self.plan = plan
        self.audit_only = audit_only
        self.needs_root = needs_root
        self.applies = applies
        self.why = why
        self.note = note

    @property
    def name(self):
        return "CIS %s %s" % (self.cis, self.title)


CHECKS = []


def add(*args, **kwargs):
    CHECKS.append(Check(*args, **kwargs))


def per_user(ctx, fn):
    """Runs fn(user) -> (ok, detail) for every local user."""
    fails, skipped, count = [], [], 0
    for u in local_users(ctx):
        if not ctx.is_root and u.name != ctx.current_user:
            skipped.append(u.name)
            continue
        ok, detail = fn(u)
        count += 1
        if not ok:
            fails.append("%s: %s" % (u.name, detail))
    if fails:
        return FAIL, "; ".join(fails)
    if skipped:
        return NEEDS_ROOT, "checked %d user(s); run with sudo to check %s" % (count, ", ".join(skipped))
    if count == 0:
        return PASS, "no local user accounts found"
    return PASS, "%d user account(s) checked" % count


def pref_check(cis, title, expected, domain, key, ok, target, why, alt=None, needs_root=False, note=None):
    """A computer-wide value in /Library/Preferences/<domain>; a profile value wins."""
    path = "/Library/Preferences/" + domain

    def test(ctx):
        if alt:
            detail = alt(ctx)
            if detail:
                return PASS, detail
        v, src = effective_pref(ctx, domain, key)
        return (PASS if ok(v) else FAIL), "%s = %s (%s)" % (key, show(v), src)

    def plan(ctx):
        if alt and alt(ctx):
            return []
        m = managed(ctx, domain)
        if key in m:
            if ok(m[key]):
                return []
            raise NotRemediable("a configuration profile sets %s; change the profile" % key)
        setting = DefaultsValue(domain=path, key=key)
        current = setting.read(ctx)
        return [(setting, current if ok(current) else target)]

    add(cis, title, expected, test, plan, needs_root=needs_root, why=why, note=note)


def user_pref_check(cis, title, expected, domain, keys, current_host, ok, target, why, note=None):
    """A per-user value; ok(key, value) and target(key, value) are called per key."""
    def test(ctx):
        def one(u):
            d = defaults_domain(ctx, domain, user=u.name, current_host=current_host)
            bad = ["%s = %s" % (k, show(d.get(k))) for k in keys if not ok(k, d.get(k))]
            return (not bad), (", ".join(bad) if bad else "ok")
        return per_user(ctx, one)

    def plan(ctx):
        items = []
        for u in local_users(ctx):
            for k in keys:
                setting = DefaultsValue(domain=domain, key=k, user=u.name, current_host=current_host)
                current = setting.read(ctx)
                items.append((setting, current if ok(k, current) else target(k, current)))
        return items

    add(cis, title, expected, test, plan, needs_root=True, why=why, note=note)


def launchd_disable_check(cis, title, label, plist, why, guard=None):
    def test(ctx):
        s = LaunchdService(label=label, plist=plist).read(ctx)
        if not os.path.exists(plist) and not s["loaded"]:
            return PASS, "not installed on this Mac"
        ok = s["disabled"] and not s["loaded"]
        return (PASS if ok else FAIL), LaunchdService(label=label, plist=plist).show(s)

    def plan(ctx):
        svc = LaunchdService(label=label, plist=plist)
        current = svc.read(ctx)
        if guard and not (current["disabled"] and not current["loaded"]):
            reason = guard(ctx)
            if reason:
                raise NotRemediable(reason)
        return [(svc, {"disabled": True, "loaded": False})]

    add(cis, title, "Disabled and not running", test, plan, needs_root=True, why=why)


def simple_check(cis, title, expected, setting_factory, ok, target, why, needs_root=False, alt=None, note=None):
    def test(ctx):
        if alt:
            detail = alt(ctx)
            if detail:
                return PASS, detail
        s = setting_factory()
        v = s.read(ctx)
        return (PASS if ok(v) else FAIL), s.show(v)

    def plan(ctx):
        if alt and alt(ctx):
            return []
        s = setting_factory()
        current = s.read(ctx)
        return [(s, current if ok(current) else target)]

    add(cis, title, expected, test, plan, needs_root=needs_root, why=why, note=note)


def profile_says(domain, key, ok, text):
    def alt(ctx):
        m = managed(ctx, domain)
        return text if key in m and ok(m[key]) else None
    return alt


def profile_value_ok(v, expected):
    if isinstance(expected, bool):
        return is_true(v) if expected else is_false(v)
    return not isinstance(v, bool) and as_int(v) == expected


def profile_checks(*ids):
    """Adds the PROFILE_CHECKS entries with these CIS numbers, in the order given."""
    table = {row[0]: row for row in PROFILE_CHECKS}
    for cis in ids:
        _, title, why, items = table[cis]

        def test(ctx, items=items):
            bad, good = [], []
            for _, domain, key, value in items:
                v = managed(ctx, domain).get(key)
                (good if profile_value_ok(v, value) else bad).append("%s = %s" % (key, show(v)))
            if bad:
                return FAIL, "%s (not set by a configuration profile; %s remediate installs %s)" % (
                    ", ".join(bad), RUN_HINT, PROFILE_FILE_NAME)
            return PASS, "%s (configuration profile)" % ", ".join(good)

        def plan(ctx, items=items):
            for _, domain, key, value in items:
                v = managed(ctx, domain).get(key)
                if v is not None and not profile_value_ok(v, value):
                    if installed_profile(ctx) is not None:
                        raise NotRemediable("%s = %s although the %s profile is installed; another "
                                            "configuration profile overrides it" % (key, show(v), PROFILE_NAME))
                    raise NotRemediable("another configuration profile sets %s = %s; change or remove that "
                                        "profile first" % (key, show(v)))
            return [(ConfigProfile(identifier=PROFILE_ID), profile_target())]

        expected = ", ".join("%s = %s" % (k, show(v)) for _, _, k, v in items) + " (configuration profile)"
        add(cis, title, expected, test, plan, why=why, note=PROFILE_NOTES.get(cis))


def tool_output(ctx, argv, needs_root=False):
    if needs_root and not ctx.is_root:
        raise NeedsRoot()
    return ctx.cached(("tool",) + tuple(argv), lambda: run(argv))


# ---- 1 Software updates ---------------------------------------------------

SU = "com.apple.SoftwareUpdate"


def t_updates_installed(ctx):
    d = defaults_domain(ctx, "/Library/Preferences/" + SU)
    problems = []
    last = d.get("LastFullSuccessfulDate")
    if isinstance(last, datetime.datetime):
        if last.tzinfo is not None:
            last = last.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        utc_now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        age = (utc_now - last).days
        if age > 30:
            problems.append("last full update check %d days ago" % age)
    else:
        problems.append("no successful full update check recorded")
    pending = d.get("RecommendedUpdates") or []
    if isinstance(pending, list) and pending:
        names = [str(x.get("Display Name") or x.get("Identifier") or "?") for x in pending if isinstance(x, dict)]
        problems.append("updates waiting: %s" % ", ".join(names))
    if problems:
        return FAIL, "; ".join(problems)
    return PASS, "checked within 30 days, nothing waiting"


def t_deferral(ctx):
    v = managed(ctx, "com.apple.applicationaccess").get("enforcedSoftwareUpdateDelay")
    if v is None:
        return PASS, "no update deferral configured"
    n = as_int(v)
    return (PASS if n is not None and n <= 30 else FAIL), "enforcedSoftwareUpdateDelay = %s days" % show(v)


def app_store_alt(ctx):
    for domain, key in ((SU, "AutomaticallyInstallAppUpdates"), ("com.apple.commerce", "AutoUpdate")):
        v, src = effective_pref(ctx, domain, key)
        if is_true(v):
            return "%s = true (%s)" % (key, src)
    return None


def build_checks():
    yes = is_true

    add("1.1", "Apple software updates installed", "Update check within 30 days and no updates waiting",
        t_updates_installed,
        audit_only="installing updates cannot be rolled back. Install them in System Settings > General > "
                   "Software Update.",
        why="Updates fix security flaws that are often already exploited.")
    pref_check("1.2", "Download new updates when available", "AutomaticDownload = true", SU, "AutomaticDownload",
               yes, True, "Downloads updates in the background so they can be installed as soon as possible.")
    pref_check("1.3", "Install macOS updates automatically", "AutomaticallyInstallMacOSUpdates = true", SU,
               "AutomaticallyInstallMacOSUpdates", yes, True,
               "Security fixes for macOS are installed without waiting for the user.",
               note="macOS updates can restart the Mac; macOS asks before it restarts.")
    pref_check("1.4", "Install App Store app updates automatically",
               "AutomaticallyInstallAppUpdates = true (or com.apple.commerce AutoUpdate = true)", SU,
               "AutomaticallyInstallAppUpdates", yes, True,
               "App Store apps also receive security fixes.", alt=app_store_alt)
    pref_check("1.5", "Install Security Responses and system files (ConfigDataInstall)",
               "ConfigDataInstall = true", SU, "ConfigDataInstall", yes, True,
               "Keeps XProtect, Gatekeeper and other protection data up to date.")
    pref_check("1.5", "Install Security Responses and system files (CriticalUpdateInstall)",
               "CriticalUpdateInstall = true", SU, "CriticalUpdateInstall", yes, True,
               "Installs Rapid Security Responses and critical fixes automatically.")
    add("1.6", "Software update deferral at most 30 days", "No deferral, or at most 30 days", t_deferral,
        audit_only="only a configuration profile can set a deferral; change it in the profile.",
        why="A long deferral leaves known vulnerabilities open.")

    # ---- 2.2 Firewall ------------------------------------------------------
    simple_check("2.2.1", "Firewall", "On (state 1 or 2)", FirewallState, lambda v: v in (1, 2), 1,
                 "The application firewall blocks unwanted incoming connections.",
                 alt=profile_says("com.apple.security.firewall", "EnableFirewall", yes,
                                  "EnableFirewall = true (configuration profile)"))
    simple_check("2.2.2", "Firewall stealth mode", "On", FirewallStealth, lambda v: v is True, True,
                 "The Mac does not answer probes such as ping, so it is harder to find on a network.",
                 alt=profile_says("com.apple.security.firewall", "EnableStealthMode", yes,
                                  "EnableStealthMode = true (configuration profile)"))

    # ---- 2.3 General -------------------------------------------------------
    profile_checks("2.3.1.2")
    simple_check("2.3.2.1", "Set time and date automatically", "On", NetworkTime, lambda v: v is True, True,
                 "Correct time is needed for certificate checks and for logs.", needs_root=True)

    def t_timed(ctx):
        r = tool_output(ctx, [LAUNCHCTL, "print", "system/com.apple.timed"], needs_root=True)
        m = re.search(r"^\s*state = (\S+)", r.stdout, re.M)
        if not m:
            raise CheckError("could not read the state of com.apple.timed")
        return (PASS if m.group(1) == "running" else FAIL), "com.apple.timed is %s" % m.group(1)

    add("2.3.2.2", "Time service running", "com.apple.timed running", t_timed, needs_root=True,
        audit_only="timed is part of macOS; if it is not running, CIS says to assume the Mac is compromised "
                   "and to reinstall macOS.",
        why="The time service keeps the clock correct.")

    def screen_sharing_guard(ctx):
        if process_running(ctx, "ARDAgent"):
            return ("Remote Management is on and uses Screen Sharing; turn off Remote Management first "
                    "(CIS 2.3.3.5) in System Settings > General > Sharing.")
        if process_running(ctx, "screensharingd"):
            return "a Screen Sharing session is active; run remediate again from the Mac itself."
        return None

    launchd_disable_check("2.3.3.1", "Screen Sharing off", "com.apple.screensharing",
                          "/System/Library/LaunchDaemons/com.apple.screensharing.plist",
                          "Screen Sharing lets other computers see and control this Mac.",
                          guard=screen_sharing_guard)
    launchd_disable_check("2.3.3.2", "File Sharing (SMB) off", "com.apple.smbd",
                          "/System/Library/LaunchDaemons/com.apple.smbd.plist",
                          "File Sharing exposes folders of this Mac to the network.")
    simple_check("2.3.3.3", "Printer Sharing off", "Off (_share_printers=0)", PrinterSharing,
                 lambda v: v is False, False, "Printer Sharing exposes the print service (CUPS) to the network.")

    def ssh_guard(ctx):
        if running_over_ssh(ctx):
            return "this session runs over SSH and would be cut off; run remediate again from the Mac itself."
        return None

    launchd_disable_check("2.3.3.4", "Remote Login (SSH) off", "com.openssh.sshd",
                          "/System/Library/LaunchDaemons/ssh.plist",
                          "Remote Login allows command-line logins from the network.", guard=ssh_guard)

    def t_ard(ctx):
        running = process_running(ctx, "ARDAgent")
        return (FAIL if running else PASS), ("ARDAgent is running" if running else "ARDAgent is not running")

    add("2.3.3.5", "Remote Management off", "ARDAgent not running", t_ard,
        audit_only="on current macOS only System Settings or MDM can turn Remote Management on again, so a "
                   "rollback is not possible. Turn it off in System Settings > General > Sharing.",
        why="Remote Management (Apple Remote Desktop) gives full remote control of the Mac.")
    launchd_disable_check("2.3.3.6", "Remote Apple Events off", "com.apple.AEServer",
                          "/System/Library/LaunchDaemons/com.apple.AEServer.plist",
                          "Remote Apple Events let other computers send AppleScript events to apps on this Mac.")

    def t_nat(ctx):
        if is_true(managed(ctx, "com.apple.MCX").get("forceInternetSharingOff")):
            return PASS, "forceInternetSharingOff = true (configuration profile)"
        v = DefaultsDictEntry(domain=NAT_PLIST, key="NAT", subkey="Enabled").read(ctx)
        return (FAIL if is_true(v) else PASS), "NAT Enabled = %s" % show(v)

    def p_nat(ctx):
        if is_true(managed(ctx, "com.apple.MCX").get("forceInternetSharingOff")):
            return []
        s = DefaultsDictEntry(domain=NAT_PLIST, key="NAT", subkey="Enabled")
        current = s.read(ctx)
        return [(s, 0 if is_true(current) else current)]

    add("2.3.3.7", "Internet Sharing off", "NAT Enabled = 0", t_nat, p_nat,
        why="Internet Sharing turns the Mac into a router and can bridge networks.",
        note="Internet Sharing may still show as on in System Settings until it is opened again.")
    user_pref_check("2.3.3.10", "Bluetooth Sharing off", "PrefKeyServicesEnabled = false (every user)",
                    "com.apple.Bluetooth", ["PrefKeyServicesEnabled"], True,
                    lambda k, v: v is not None and is_false(v), lambda k, v: False,
                    "Bluetooth Sharing lets nearby devices browse and send files.")

    def t_time_machine(ctx):
        d = defaults_domain(ctx, "/Library/Preferences/com.apple.TimeMachine")
        dests = d.get("Destinations") or []
        if not dests:
            return PASS, "Time Machine has no backup destination"
        bad = [str(x.get("LastKnownVolumeName") or "?") for x in dests
               if isinstance(x, dict) and x.get("LastKnownEncryptionState") == "NotEncrypted"]
        if bad:
            return FAIL, "not encrypted: %s" % ", ".join(bad)
        return PASS, "%d destination(s), none unencrypted" % len(dests)

    add("2.3.4.2", "Time Machine backups encrypted", "No backup destination is unencrypted", t_time_machine,
        needs_root=True,
        audit_only="a backup disk cannot be encrypted by a script. Choose Encrypt Backup when you add the disk "
                   "in System Settings > General > Time Machine. If the value cannot be read, give Terminal "
                   "Full Disk Access.",
        why="Unencrypted backups expose all data if the backup disk is lost or stolen.")

    # ---- 2.6 Privacy and Security -------------------------------------------
    def t_gatekeeper(ctx):
        r = tool_output(ctx, [SPCTL, "--status"])
        ok = "assessments enabled" in r.text
        return (PASS if ok else FAIL), clean(r.text, 80)

    profile_checks("2.6.3.1", "2.6.3.2", "2.6.3.3", "2.6.3.4", "2.6.4")

    add("2.6.5", "Gatekeeper", "assessments enabled", t_gatekeeper,
        audit_only="since macOS 15, Gatekeeper cannot be turned off again from the command line, so a rollback "
                   "is not possible. Turn it on with: sudo spctl --global-enable",
        why="Gatekeeper blocks apps that are not signed by an identified developer or not notarized.")

    def t_filevault(ctx):
        r = tool_output(ctx, [FDESETUP, "status"])
        ok = "FileVault is On" in r.text
        return (PASS if ok else FAIL), clean(r.text, 80)

    add("2.6.6", "FileVault", "FileVault is On", t_filevault,
        audit_only="turning on FileVault creates a recovery key that you must keep safe. Turn it on in System "
                   "Settings > Privacy & Security > FileVault.",
        why="FileVault encrypts the startup disk, so data cannot be read if the Mac is lost or stolen.")

    profile_checks("2.6.6")

    rights = ["system.preferences", "system.preferences.energysaver", "system.preferences.network",
              "system.preferences.printing", "system.preferences.sharing", "system.preferences.softwareupdate",
              "system.preferences.startupdisk", "system.preferences.timemachine"]

    def right_ok(d):
        return (d.get("shared") is False and d.get("group") == "admin" and d.get("authenticate-user") is True
                and d.get("session-owner") is False)

    def t_rights(ctx):
        bad = []
        for right in rights:
            if not right_ok(authdb_dict(AuthorizationRight(right=right).read(ctx))):
                bad.append(right)
        if bad:
            return FAIL, "not admin-only: %s" % ", ".join(bad)
        return PASS, "all %d rights need an administrator" % len(rights)

    def p_rights(ctx):
        items = []
        for right in rights:
            s = AuthorizationRight(right=right)
            xml = s.read(ctx)
            d = authdb_dict(xml)
            if right_ok(d):
                items.append((s, xml))
                continue
            for k in AUTHDB_VOLATILE:
                d.pop(k, None)
            d.update({"class": "user", "shared": False, "authenticate-user": True, "session-owner": False,
                      "group": "admin"})
            items.append((s, plistlib.dumps(d, fmt=plistlib.FMT_XML).decode("utf-8")))
        return items

    add("2.6.8", "Administrator password for system-wide settings",
        "shared=false, group=admin, authenticate-user=true, session-owner=false", t_rights, p_rights,
        needs_root=True,
        why="Otherwise a standard user can change settings such as network, sharing and startup disk.")

    # ---- 2.7 Desktop and Dock ----------------------------------------------
    corners = ["wvous-tl-corner", "wvous-tr-corner", "wvous-bl-corner", "wvous-br-corner"]
    user_pref_check("2.7.1", "No hot corner disables the screen saver", "No wvous-*-corner = 6 (every user)",
                    "com.apple.dock", corners, False, lambda k, v: as_int(v) != 6, lambda k, v: None,
                    "A hot corner set to Disable Screen Saver keeps the screen from locking.",
                    note="The Dock picks up the hot corner change at the next login.")

    # ---- 2.9 Spotlight ------------------------------------------------------
    profile_checks("2.9.1")

    # ---- 2.10 Energy -------------------------------------------------------
    def pmset_check(cis, title, name, why, applies=None):
        def test(ctx):
            vals = PmsetValue(name=name).read(ctx)
            if not vals:
                return PASS, "%s is not supported on this Mac" % name
            bad = {s: v for s, v in vals.items() if v != 0}
            return (FAIL if bad else PASS), PmsetValue(name=name).show(vals)

        def plan(ctx):
            s = PmsetValue(name=name)
            current = s.read(ctx)
            return [(s, {src: 0 for src in current})] if current else []

        add(cis, title, "%s 0 on every power source" % name, test, plan, why=why, applies=applies)

    pmset_check("2.10.2", "Wake for network access off", "womp", "Wake for network access lets network packets wake the Mac.")

    # ---- 2.11 Lock Screen --------------------------------------------------
    def idle_ok(k, v):
        n = as_int(v)
        return n is not None and 0 < n <= 900

    def t_idle(ctx):
        m = managed(ctx, "com.apple.screensaver")
        if idle_ok("idleTime", m.get("idleTime")):
            return PASS, "idleTime = %s (configuration profile)" % show(m.get("idleTime"))
        return per_user(ctx, lambda u: _idle_one(ctx, u))

    def _idle_one(ctx, u):
        v = defaults_domain(ctx, "com.apple.screensaver", user=u.name, current_host=True).get("idleTime")
        return idle_ok("idleTime", v), "idleTime = %s" % show(v)

    def p_idle(ctx):
        if idle_ok("idleTime", managed(ctx, "com.apple.screensaver").get("idleTime")):
            return []
        items = []
        for u in local_users(ctx):
            s = DefaultsValue(domain="com.apple.screensaver", key="idleTime", user=u.name, current_host=True)
            current = s.read(ctx)
            items.append((s, current if idle_ok("idleTime", current) else 900))
        return items

    add("2.11.1", "Screen saver starts after at most 15 minutes", "idleTime 1 to 900 seconds (every user)",
        t_idle, p_idle, needs_root=True,
        why="Starts the screen saver, and with it the screen lock, after at most 15 minutes of inactivity.",
        note="Users see the new screen saver time after their next login.")

    def t_screenlock(ctx):
        m = managed(ctx, "com.apple.screensaver")
        delay = as_int(m.get("askForPasswordDelay"))
        if is_true(m.get("askForPassword")) and delay is not None and 0 <= delay <= 5:
            return PASS, "askForPasswordDelay = %d (configuration profile)" % delay

        def one(u):
            r = run(as_user(ctx, u.name, [SYSADMINCTL, "-screenLock", "status"]))
            t = r.text
            if re.search(r"screenLock delay is immediate", t, re.I):
                return True, "immediate"
            mm = re.search(r"screenLock delay is (\d+) seconds", t, re.I)
            if mm:
                return int(mm.group(1)) <= 5, "%s seconds" % mm.group(1)
            if re.search(r"screenLock is off", t, re.I):
                return False, "off"
            raise CheckError("could not read the screen lock setting of %s: %s" % (u.name, clean(t, 100)))
        return per_user(ctx, one)

    add("2.11.2", "Password required immediately or within 5 seconds", "screenLock immediate or <= 5 seconds",
        t_screenlock, needs_root=True,
        audit_only="changing it needs the password of each user. Set 'Require password after screen saver "
                   "begins or display is turned off' to Immediately in System Settings > Lock Screen.",
        why="The screen must lock as soon as the screen saver starts or the display sleeps.")
    pref_check("2.11.4", "Login window shows name and password fields", "SHOWFULLNAME = true",
               "com.apple.loginwindow", "SHOWFULLNAME", yes, True,
               "Hides the list of user accounts from anyone at the login window.",
               note="The login window changes after the next logout or restart.")
    pref_check("2.11.5", "Password hints not shown", "RetriesUntilHint = 0", "com.apple.loginwindow",
               "RetriesUntilHint", lambda v: as_int(v) == 0, 0, "Password hints can help others guess the password.")

    # ---- 2.12 Users and Groups ---------------------------------------------
    def users_with_hints(ctx):
        r = run([DSCL, ".", "-list", "/Users", "hint"])
        if r.rc != 0:
            raise CheckError("could not list password hints: %s" % clean(r.text, 120))
        names = []
        for line in r.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[1].strip():
                if not USER_RE.match(parts[0]):
                    raise CheckError("unexpected user name in the dscl output")
                names.append(parts[0])
        return names

    def t_hints(ctx):
        names = users_with_hints(ctx)
        return (FAIL if names else PASS), ("password hint set for: %s" % ", ".join(names) if names else "no hints")

    def p_hints(ctx):
        items = []
        for name in users_with_hints(ctx):
            s = UserHint(user=name)
            items.append((s, None))
        return items

    add("2.12.1", "No user has a password hint", "No hint attribute", t_hints, p_hints,
        why="Password hints can be read by every local user and can give the password away.")

    # ---- 2.13 Login Window -------------------------------------------------
    def guest_alt(ctx):
        m = managed(ctx, "com.apple.MCX")
        if is_true(m.get("DisableGuestAccount")) and is_false(m.get("EnableGuestAccount")):
            return "Guest account disabled by a configuration profile"
        return None

    pref_check("2.13.1", "Guest account off", "GuestEnabled = false", "com.apple.loginwindow", "GuestEnabled",
               lambda v: v is not None and is_false(v), False,
               "The Guest account lets anyone use the Mac without a password.", alt=guest_alt)
    simple_check("2.13.2", "Guest access to shared folders off", "SMB guest access disabled", SmbGuestAccess,
                 lambda v: v is False, False,
                 "Guest access lets anyone on the network open shared folders without a password.", needs_root=True)

    def t_autologin(ctx):
        if is_true(managed(ctx, "com.apple.loginwindow").get("com.apple.login.mcx.DisableAutoLoginClient")):
            return PASS, "automatic login blocked by a configuration profile"
        v, _ = effective_pref(ctx, "com.apple.loginwindow", "autoLoginUser")
        kc = os.path.lexists("/etc/kcpassword")
        problems = []
        if v is not None:
            problems.append("autoLoginUser = %s" % show(v))
        if kc:
            problems.append("/etc/kcpassword exists")
        return (FAIL if problems else PASS), (", ".join(problems) if problems else "automatic login off")

    add("2.13.3", "Automatic login off", "No autoLoginUser and no /etc/kcpassword", t_autologin,
        audit_only="turning automatic login on again needs the user's password, so a rollback is not possible. "
                   "Turn it off in System Settings > Users & Groups; that also deletes /etc/kcpassword.",
        why="Automatic login skips the password, and /etc/kcpassword keeps the password in a reversible form.")

    # ---- 2.18 Keyboard -----------------------------------------------------
    profile_checks("2.18.1")

    # ---- 3 Logging and Auditing ---------------------------------------------
    auditd_applies = (lambda ctx: None if os.path.exists(AUDITD_PLIST)
                      else "this macOS no longer includes auditd")
    auditd = LaunchdService(label="com.apple.auditd", plist=AUDITD_PLIST)

    def t_auditd(ctx):
        f = read_file_state(AUDIT_CONTROL)
        s = auditd.read(ctx)
        problems = []
        if not f["exists"]:
            problems.append("%s is missing" % AUDIT_CONTROL)
        if s["disabled"] or not s["loaded"]:
            problems.append("auditd is %s" % auditd.show(s))
        return (FAIL if problems else PASS), (", ".join(problems) if problems else "auditd enabled and loaded")

    def p_auditd(ctx):
        fc = FileContent(path=AUDIT_CONTROL)
        current = fc.read(ctx)
        target = current
        if not current["exists"]:
            example = read_file_state(AUDIT_CONTROL_EXAMPLE)
            if not example["exists"]:
                raise NotRemediable("%s is missing, so audit_control cannot be created" % AUDIT_CONTROL_EXAMPLE)
            target = dict(example, mode=0o400, uid=0, gid=0)
        return [(fc, target), (auditd, {"disabled": False, "loaded": True})]

    add("3.1", "Security auditing (auditd) on", "audit_control exists, auditd enabled and loaded", t_auditd,
        p_auditd, needs_root=True, applies=auditd_applies,
        why="Security auditing records logins, authorizations and administrative actions.",
        note="Restart the Mac so that security auditing starts with the new configuration.")

    def install_log_ok(text):
        ttls = re.findall(r"\bttl=(\d+)", text)
        return bool(ttls) and all(int(t) >= 365 for t in ttls) and "all_max=" not in text

    def t_install_log(ctx):
        text = file_text(read_file_state(ASL_INSTALL)) or ""
        ttls = re.findall(r"\bttl=(\d+)", text)
        detail = "ttl=%s%s" % (",".join(ttls) or "(none)", ", all_max is set" if "all_max=" in text else "")
        return (PASS if install_log_ok(text) else FAIL), detail

    def p_install_log(ctx):
        fc = FileContent(path=ASL_INSTALL)
        current = fc.read(ctx)
        text = file_text(current)
        if text is None:
            raise NotRemediable("%s does not exist" % ASL_INSTALL)
        if install_log_ok(text):
            return [(fc, current)]
        lines = []
        for line in text.splitlines(True):
            if not line.lstrip().startswith("#") and re.search(r"\bfile\s+/var/log/install\.log", line):
                end = "\n" if line.endswith("\n") else ""
                body = re.sub(r"\s*\ball_max=\S+", "", line.rstrip("\n"))
                if re.search(r"\bttl=\d+", body):
                    body = re.sub(r"\bttl=(\d+)", lambda m: "ttl=%d" % max(365, int(m.group(1))), body)
                else:
                    body += " ttl=365"
                line = body + end
            lines.append(line)
        return [(fc, dict(current, data=base64.b64encode("".join(lines).encode("utf-8")).decode("ascii")))]

    add("3.3", "install.log kept 365 days without a size limit", "ttl >= 365 and no all_max", t_install_log,
        p_install_log, applies=lambda ctx: None if os.path.exists(ASL_INSTALL) else "%s does not exist" % ASL_INSTALL,
        why="Install logs show what software was installed and when.")

    def expire_ok(value):
        if value is None:
            return False
        m = re.search(r"(\d+)\s*d\b", value, re.I)
        if not m or int(m.group(1)) < 30:
            return False
        has_size = re.search(r"\d+\s*[BKMGT]\b", value, re.I)
        return not has_size or bool(re.search(r"\bAND\b", value, re.I))

    def expire_value(text):
        for line in (text or "").splitlines():
            m = re.match(r"\s*expire-after\s*:\s*(.*?)\s*$", line)
            if m:
                return m.group(1)
        return None

    def t_expire(ctx):
        text = file_text(read_file_state(AUDIT_CONTROL))
        if text is None:
            return FAIL, "%s is missing" % AUDIT_CONTROL
        v = expire_value(text)
        return (PASS if expire_ok(v) else FAIL), "expire-after:%s" % show(v)

    def p_expire(ctx):
        fc = FileContent(path=AUDIT_CONTROL)
        current = fc.read(ctx)
        text = file_text(current)
        if text is None:
            raise NotRemediable("%s is missing (see CIS 3.1)" % AUDIT_CONTROL)
        if expire_ok(expire_value(text)):
            return [(fc, current)]
        if re.search(r"(?m)^\s*expire-after\s*:", text):
            new = re.sub(r"(?m)^\s*expire-after\s*:.*$", "expire-after:60d", text)
        else:
            new = text + ("" if text.endswith("\n") or not text else "\n") + "expire-after:60d\n"
        return [(fc, dict(current, data=base64.b64encode(new.encode("utf-8")).decode("ascii")))]

    add("3.4", "Security audit logs kept at least 30 days", "expire-after at least 30d (no size limit that "
        "could delete them sooner)", t_expire, p_expire, needs_root=True, applies=auditd_applies,
        why="Audit logs must be kept long enough to investigate incidents.")

    def audit_files(ctx):
        """audit_control and the files in its dir: folder, with their lstat results."""
        result = []
        try:
            st = os.lstat(real_target(AUDIT_CONTROL))
        except FileNotFoundError:
            return result
        result.append((real_target(AUDIT_CONTROL), st))
        text = file_text(read_file_state(AUDIT_CONTROL)) or ""
        m = re.search(r"(?m)^\s*dir\s*:\s*(\S+)", text)
        folder = m.group(1) if m else "/var/audit"
        if not folder.startswith("/") or not os.path.isdir(folder):
            return result
        issue = path_issue(folder)
        if issue:
            raise CheckError("audit folder %s is not protected: %s" % (folder, issue))
        for name in sorted(os.listdir(folder)):
            p = os.path.join(os.path.realpath(folder), name)
            st = os.lstat(p)
            if stat.S_ISREG(st.st_mode):
                result.append((p, st))
        return result

    def audit_file_ok(st):
        return st.st_uid == 0 and st.st_gid == 0 and not (stat.S_IMODE(st.st_mode) & 0o037)

    def t_audit_access(ctx):
        files = audit_files(ctx)
        if not files:
            return PASS, "no audit configuration or records"
        bad = [p for p, st in files if not audit_file_ok(st)]
        return (FAIL if bad else PASS), ("not root-only: %s" % ", ".join(bad[:5]) if bad
                                         else "%d file(s) root-only" % len(files))

    def p_audit_access(ctx):
        items = []
        for p, st in audit_files(ctx):
            s = FileMode(path=p)
            current = s.read(ctx)
            items.append((s, current if audit_file_ok(st) else
                          dict(current, mode=current["mode"] & ~0o037, uid=0, gid=0)))
        return items

    add("3.5", "Access to audit records controlled", "Owner root:wheel, no write for group, no access for others",
        t_audit_access, p_audit_access, needs_root=True, applies=auditd_applies,
        why="Only root may read or change the audit configuration and the audit records.")

    # ---- 4 Network ---------------------------------------------------------
    launchd_disable_check("4.2", "HTTP server (Apache) off", "org.apache.httpd",
                          "/System/Library/LaunchDaemons/org.apache.httpd.plist",
                          "The built-in web server is not needed on a workstation and adds attack surface.")

    def t_nfs(ctx):
        enabled = NfsService().read(ctx)
        exports = os.path.lexists(NFS_EXPORTS)
        problems = (["nfsd service enabled"] if enabled else []) + (["%s exists" % NFS_EXPORTS] if exports else [])
        return (FAIL if problems else PASS), (", ".join(problems) if problems else "nfsd disabled, no exports")

    def p_nfs(ctx):
        svc, fc = NfsService(), FileContent(path=NFS_EXPORTS)
        return [(svc, False), (fc, {"exists": False})]

    add("4.3", "NFS server off", "nfsd disabled and no /etc/exports", t_nfs, p_nfs, needs_root=True,
        why="The NFS server shares folders with other computers on the network.")

    # ---- 5.1 File system permissions -----------------------------------------
    users_dir = "/System/Volumes/Data/Users" if os.path.isdir("/System/Volumes/Data/Users") else "/Users"

    def home_dirs():
        result = []
        for name in sorted(os.listdir(users_dir)):
            if "Shared" in name or "Guest" in name or name.startswith("."):
                continue
            p = os.path.join(users_dir, name)
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode):
                result.append((p, st))
        return result

    def t_homes(ctx):
        bad = ["%s (%04o)" % (p, stat.S_IMODE(st.st_mode)) for p, st in home_dirs()
               if stat.S_IMODE(st.st_mode) & 0o066]
        return (FAIL if bad else PASS), ("readable by others: %s" % ", ".join(bad) if bad else "all home folders private")

    def p_homes(ctx):
        items = []
        for p, st in home_dirs():
            s = FileMode(path=p)
            current = s.read(ctx)
            items.append((s, dict(current, mode=current["mode"] & ~0o066)))
        return items

    add("5.1.1", "Home folders private", "No read or write access for group or others (700, 710 or 711)",
        t_homes, p_homes, needs_root=True,
        why="Other local users must not be able to read or change files in someone else's home folder.")

    def t_sip(ctx):
        r = tool_output(ctx, [CSRUTIL, "status"])
        return (PASS if re.search(r"status:\s*enabled", r.text) else FAIL), clean(r.text, 80)

    add("5.1.2", "System Integrity Protection", "enabled", t_sip,
        audit_only="SIP can only be turned on from macOS Recovery: restart into Recovery, open Terminal, run "
                   "csrutil enable and restart.",
        why="SIP stops even root from changing protected parts of macOS.")

    def t_amfi(ctx):
        r = tool_output(ctx, [NVRAM, "boot-args"])
        bad = re.search(r"amfi_get_out_of_my_way=(1|0x1)\b", r.text)
        return (FAIL if bad else PASS), ("AMFI is disabled in boot-args" if bad else "AMFI not disabled")

    add("5.1.3", "Apple Mobile File Integrity", "boot-args without amfi_get_out_of_my_way=1", t_amfi,
        audit_only="boot-args are a firmware setting; remove the AMFI argument with sudo nvram boot-args=\"\" "
                   "after finding out why it was set.",
        why="AMFI enforces code signing; turning it off lets unsigned code run.")

    def t_ssv(ctx):
        r = tool_output(ctx, [CSRUTIL, "authenticated-root", "status"])
        return (PASS if re.search(r"status:\s*enabled", r.text) else FAIL), clean(r.text, 80)

    add("5.1.4", "Signed System Volume", "Authenticated Root status: enabled", t_ssv,
        audit_only="if the Signed System Volume is off, CIS says to assume the Mac is compromised and to "
                   "reinstall macOS.",
        why="The sealed system volume is cryptographically protected against tampering.")

    apps_dir = ("/System/Volumes/Data/Applications" if os.path.isdir("/System/Volumes/Data/Applications")
                else "/Applications")

    def world_writable_apps(ctx):
        def load():
            found = []
            for dirpath, dirnames, _ in os.walk(apps_dir):
                keep = []
                for d in dirnames:
                    if d == "Xcode.app":
                        continue
                    keep.append(d)
                    if d.lower().endswith(".app"):
                        full = os.path.join(dirpath, d)
                        try:
                            st = os.lstat(full)
                        except OSError:
                            continue
                        if stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_IWOTH:
                            found.append(full)
                dirnames[:] = keep
            return found
        return ctx.cached("ww-apps", load)

    def system_skip(path):
        return re.search(r"downloadDir|locks", path) is not None

    def world_writable_system(ctx):
        def load():
            found = []
            for dirpath, dirnames, _ in os.walk("/System/Volumes/Data/System"):
                for d in dirnames:
                    full = os.path.join(dirpath, d)
                    if system_skip(full):
                        continue
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    if stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_IWOTH:
                        found.append(full)
            return found
        return ctx.cached("ww-system", load)

    def remove_world_write(ctx, roots, skip=None):
        items, seen = [], set()
        for top in roots:
            for dirpath, dirnames, filenames in os.walk(top):
                for p in [dirpath] + [os.path.join(dirpath, n) for n in dirnames + filenames]:
                    if p in seen or (skip and skip(p)):
                        continue
                    seen.add(p)
                    try:
                        st = os.lstat(p)
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode) or not st.st_mode & stat.S_IWOTH:
                        continue
                    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                        continue
                    s = FileMode(path=p)
                    current = s.read(ctx)
                    items.append((s, dict(current, mode=current["mode"] & ~stat.S_IWOTH)))
        return items

    def t_apps(ctx):
        found = world_writable_apps(ctx)
        return (FAIL if found else PASS), ("world-writable: %s" % ", ".join(found[:5]) if found else "none")

    add("5.1.5", "Applications not world-writable", "No world-writable .app in /Applications (Xcode excepted)",
        t_apps, lambda ctx: remove_world_write(ctx, world_writable_apps(ctx)), needs_root=True,
        why="Any user or process could change a world-writable app, which then runs with the rights of the "
            "user who opens it.")

    def t_system_folder(ctx):
        found = world_writable_system(ctx)
        return (FAIL if found else PASS), ("world-writable: %s" % ", ".join(found[:5]) if found else "none")

    add("5.1.6", "No world-writable folders in /System", "No world-writable folder (downloadDir and locks excepted)",
        t_system_folder, lambda ctx: remove_world_write(ctx, world_writable_system(ctx), system_skip),
        needs_root=True,
        why="World-writable system folders let any process plant files that system components may use.")

    # ---- 5.2 Password policy -------------------------------------------------
    def pw(ctx):
        return ctx.cached("pw-summary", lambda: pw_summary(PasswordPolicy().read(ctx)))

    def pw_target(ctx):
        s = pw(ctx)
        lockout = s["lockout"] if s["lockout"] is not None and 1 <= s["lockout"] <= 5 else 5
        reset = max(1, s["reset_seconds"] // 60) if s["reset_seconds"] else 15
        minlen = max(s["minlen"] or 0, 15)
        history = max(s["history"] or 0, 24)
        age = s["maxage_days"] if s["maxage_days"] is not None and 1 <= s["maxage_days"] <= 365 else 365
        return {"globalpolicy": "maxFailedLoginAttempts=%d minutesUntilFailedLoginReset=%d minChars=%d "
                                "usingHistory=%d maxMinutesUntilChangePassword=%d"
                                % (lockout, reset, minlen, history, age * 24 * 60)}

    def pw_check(cis, title, expected, field, ok, why):
        def test(ctx):
            v = pw(ctx)[field]
            return (PASS if v is not None and ok(v) else FAIL), "%s = %s" % (field, show(v))
        add(cis, title, expected, test, lambda ctx: [(PasswordPolicy(), pw_target(ctx))], needs_root=True,
            why=why, note="The password policy applies the next time a password is changed; a password older "
                          "than 365 days must be changed at the next login.")

    pw_check("5.2.1", "Account lockout after at most 5 failed attempts", "1 to 5 attempts", "lockout",
             lambda v: 1 <= v <= 5, "Locking the account after a few wrong passwords slows down guessing. "
             "Remediation also unlocks the account automatically after 15 minutes.")
    pw_check("5.2.2", "Minimum password length 15", "At least 15 characters", "minlen", lambda v: v >= 15,
             "Long passwords are much harder to guess or crack.")
    pw_check("5.2.7", "Password expires after at most 365 days", "1 to 365 days", "maxage_days",
             lambda v: 1 <= v <= 365, "Limits how long a stolen password stays useful.")
    pw_check("5.2.8", "Password history at least 24", "At least 24 remembered passwords", "history",
             lambda v: v >= 24, "Stops a recent password from being used again.")

    # ---- 5.3 Encryption ----------------------------------------------------
    skip_roles = {"Preboot", "Recovery", "VM", "Update", "xART", "Hardware", "Baseband", "Installer",
                  "Prelogin", "iSCPreboot"}

    def volumes(ctx, location):
        def load():
            roles = {}
            r = run([DISKUTIL, "apfs", "list", "-plist"])
            if r.rc == 0:
                for c in parse_plist(r.out, "diskutil apfs list").get("Containers", []) or []:
                    for v in c.get("Volumes", []) or []:
                        roles[v.get("DeviceIdentifier")] = set(v.get("Roles", []) or [])
            r = run([DISKUTIL, "list", "-plist", location])
            if r.rc != 0:
                raise CheckError("diskutil list %s failed: %s" % (location, clean(r.text, 120)))
            candidates = []
            for disk in parse_plist(r.out, "diskutil list").get("AllDisksAndPartitions", []) or []:
                for v in disk.get("APFSVolumes", []) or []:
                    candidates.append(v.get("DeviceIdentifier"))
                if location == "external":
                    for p in disk.get("Partitions", []) or []:
                        if p.get("Content") == "Apple_HFS":
                            candidates.append(p.get("DeviceIdentifier"))
            result = []
            for dev in candidates:
                if not isinstance(dev, str) or not re.match(r"disk\d+(s\d+)*\Z", dev) or roles.get(dev, set()) & skip_roles:
                    continue
                r = run([DISKUTIL, "info", "-plist", dev])
                if r.rc != 0:
                    continue
                info = parse_plist(r.out, "diskutil info")
                name = str(info.get("VolumeName") or dev)
                if name in ("Preboot", "Recovery", "VM", "Update") or "CoreSimulator" in str(info.get("MountPoint") or ""):
                    continue
                if location == "external" and info.get("WritableVolume") is False:
                    continue
                result.append((name, info.get("FileVault") is True))
            return result
        return ctx.cached(("volumes", location), load)

    def volume_test(location):
        def test(ctx):
            vols = volumes(ctx, location)
            bad = [n for n, enc in vols if not enc]
            if bad:
                return FAIL, "not encrypted: %s" % ", ".join(bad)
            return PASS, ("%d volume(s) encrypted" % len(vols)) if vols else "no %s user volumes" % location
        return test

    add("5.3.1", "Internal user volumes encrypted", "Every internal APFS user volume encrypted (FileVault)",
        volume_test("internal"),
        audit_only="encrypting a volume means erasing it or turning on FileVault; use Disk Utility or System "
                   "Settings > Privacy & Security > FileVault.",
        why="All internal user volumes must be encrypted to protect data at rest.")
    add("5.3.2", "External user volumes encrypted", "Every writable external APFS or HFS+ volume encrypted",
        volume_test("external"),
        audit_only="an external volume can only be encrypted by erasing it as APFS (Encrypted) in Disk Utility, "
                   "or with Encrypt in the Finder.",
        why="External disks get lost or stolen; encryption protects their data.")

    # ---- 5.4, 5.5, 5.11 sudo ---------------------------------------------------
    def sudo_defaults(ctx):
        r = tool_output(ctx, [SUDO, "-V"], needs_root=True)
        if r.rc != 0:
            raise CheckError("sudo -V failed: %s" % clean(r.text, 120))
        return r.stdout

    sudoers_dir = "/private/etc/sudoers.d"

    def sudoers_plan(ctx, line):
        fc = FileContent(path=SUDOERS_FILE)
        current = fc.read(ctx)
        text = file_text(current) or SUDOERS_HEADER
        if line not in text.splitlines():
            text = text + ("" if text.endswith("\n") else "\n") + line + "\n"
        return [(fc, file_target(text, mode=0o440))]

    def sudo_check(cis, title, expected, marker, line, why):
        def test(ctx):
            ok = marker in sudo_defaults(ctx)
            return (PASS if ok else FAIL), ("%s" % marker if ok else "not set: %s" % line)
        add(cis, title, expected, test, lambda ctx: sudoers_plan(ctx, line), needs_root=True, why=why)

    def t_sudo_timeout(ctx):
        problems = []
        if "Authentication timestamp timeout: 0.0 minutes" not in sudo_defaults(ctx):
            problems.append("sudo timeout is not 0")
        st = os.lstat(sudoers_dir)
        if st.st_uid != 0 or st.st_gid != 0 or stat.S_IMODE(st.st_mode) & 0o022:
            problems.append("%s is not owned by root:wheel or is writable by others" % sudoers_dir)
        return (FAIL if problems else PASS), (", ".join(problems) if problems else "timeout 0, sudoers.d root:wheel")

    def p_sudo_timeout(ctx):
        s = FileMode(path=sudoers_dir)
        current = s.read(ctx)
        items = [(s, dict(current, uid=0, gid=0, mode=current["mode"] & ~0o022))]
        if "Authentication timestamp timeout: 0.0 minutes" not in sudo_defaults(ctx):
            items += sudoers_plan(ctx, "Defaults timestamp_timeout=0")
        return items

    add("5.4", "sudo asks for the password every time", "timestamp_timeout=0, /etc/sudoers.d owned by root:wheel",
        t_sudo_timeout, p_sudo_timeout, needs_root=True,
        why="A stolen or unattended terminal cannot reuse an earlier sudo password.",
        note="sudo now asks for the password every time.")
    sudo_check("5.5", "Separate sudo timestamp per terminal", "timestamp_type=tty",
               "Type of authentication timestamp record: tty", "Defaults timestamp_type=tty",
               "One authenticated terminal does not enable sudo in other terminals.")
    sudo_check("5.11", "sudo logs allowed commands", "log_allowed", "Log when a command is allowed by sudoers",
               "Defaults log_allowed", "Keeps a record of administrative commands.")

    # ---- 5.6, 5.9, 5.10 --------------------------------------------------------
    def t_root(ctx):
        r = run([DSCL, ".", "-read", "/Users/root", "AuthenticationAuthority"])
        if "No such key" in r.text:
            return PASS, "root account disabled"
        if r.rc == 0 and "AuthenticationAuthority" in r.stdout:
            return FAIL, "root has an AuthenticationAuthority (root account enabled)"
        raise CheckError("could not read the root account: %s" % clean(r.text, 120))

    add("5.6", "root account disabled", "No AuthenticationAuthority for root", t_root,
        audit_only="enabling root again needs a new root password, so a rollback is not possible. Disable it in "
                   "Directory Utility > Edit > Disable Root User.",
        why="The root account should stay disabled; administrators use sudo instead.")

    def t_guest_home(ctx):
        exists = os.path.lexists(os.path.join(users_dir, "Guest"))
        return (FAIL if exists else PASS), ("%s/Guest exists" % users_dir if exists else "no Guest home folder")

    add("5.9", "No Guest home folder", "/Users/Guest does not exist", t_guest_home,
        audit_only="deleting a folder cannot be rolled back. Check what it contains, then delete it with: "
                   "sudo rm -R /Users/Guest",
        why="A leftover Guest home folder can contain data from an earlier Guest account.")

    def t_xprotect(ctx):
        r = tool_output(ctx, [XPROTECT, "status"], needs_root=True)
        t = r.text
        launch = re.search(r"launch scans:\s*enabled", t, re.I)
        background = re.search(r"background scans:\s*enabled", t, re.I)
        if r.rc != 0 and not (launch or background):
            raise CheckError("xprotect status failed: %s" % clean(t, 120))
        ok = bool(launch and background)
        return (PASS if ok else FAIL), clean(t, 100)

    add("5.10", "XProtect running", "launch scans and background scans enabled", t_xprotect, needs_root=True,
        audit_only="XProtect is part of macOS and can only be turned off with SIP off; if it is not running, "
                   "find out why. Update it with: sudo xprotect update",
        why="XProtect is the malware protection built into macOS.")

    # ---- 6 Applications ------------------------------------------------------
    profile_checks("6.3.1", "6.3.3", "6.3.4", "6.3.6", "6.3.7", "6.3.10", "6.4.1")


build_checks()


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

class Out(object):
    COLORS = {"green": "32", "red": "31", "yellow": "33", "cyan": "36"}

    def __init__(self):
        self.lines = []
        self.color = sys.stdout.isatty()

    def say(self, text="", color=None):
        self.lines.append(text)
        if self.color and color:
            sys.stdout.write("\033[%sm%s\033[0m\n" % (self.COLORS[color], text))
        else:
            sys.stdout.write(text + "\n")
        sys.stdout.flush()


def evaluate(chk, ctx):
    if chk.applies:
        try:
            reason = chk.applies(ctx)
        except Exception:
            reason = None
        if reason:
            return NA, reason
    if chk.needs_root and not ctx.is_root:
        return NEEDS_ROOT, "run the audit with sudo to check this"
    try:
        status, detail = chk.test(ctx)
        return status, clean(detail, 300)
    except NeedsRoot:
        return NEEDS_ROOT, "run the audit with sudo to check this"
    except PermissionError as e:
        if not ctx.is_root:
            return NEEDS_ROOT, "run the audit with sudo to check this"
        return UNKNOWN, clean(e, 200)
    except (CheckError, Gone) as e:
        return UNKNOWN, clean(e, 200)
    except Exception as e:
        return UNKNOWN, clean("unexpected error: %s: %s" % (type(e).__name__, e), 200)


def header(out, ctx, mode):
    version, major = macos_version(ctx)
    out.say("macOS Security Baseline %s (%s) - %s" % (VERSION, mode, now_iso()))
    out.say("Computer: %s, macOS %s, %s, %s" % (clean(socket.gethostname()), version or "unknown",
                                               "Apple silicon" if apple_silicon(ctx) else "Intel",
                                               "running as root" if ctx.is_root else "not running as root"))
    out.say("Benchmark: %s" % BENCHMARK)
    if major > BENCHMARK_MAJOR:
        out.say("Note: this macOS is newer than the benchmark. Settings that cannot be read are reported as "
                "UNKNOWN instead of being guessed.", "yellow")
    elif major < BENCHMARK_MAJOR:
        out.say("Note: this macOS is older than the benchmark (macOS %d). The audit runs, but remediate "
                "refuses to change anything." % BENCHMARK_MAJOR, "yellow")
    out.say()


def write_log(out, ctx):
    try:
        if ctx.is_root:
            ensure_root_dir(ROOT_LOG_DIR)
            path = os.path.join(ROOT_LOG_DIR, LOG_NAME)
            write_file_atomic(path, ("\n".join(out.lines) + "\n").encode("utf-8"), 0o600, 0, 0)
        else:
            folder = os.path.expanduser("~/Library/Logs/SecurityBaseline")
            os.makedirs(folder, mode=0o700, exist_ok=True)
            path = os.path.join(folder, LOG_NAME)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("\n".join(out.lines) + "\n")
        out.say("Log: %s" % path)
    except Exception as e:
        out.say("Could not write the log file: %s" % clean(e, 200), "yellow")


def cmd_audit(ctx):
    out = Out()
    header(out, ctx, "audit")
    counts = {PASS: 0, FAIL: 0, UNKNOWN: 0, NEEDS_ROOT: 0, NA: 0}
    colors = {PASS: "green", FAIL: "red", UNKNOWN: "yellow", NEEDS_ROOT: "cyan", NA: None}
    for chk in CHECKS:
        status, detail = evaluate(chk, ctx)
        counts[status] += 1
        tag = "[%s]" % status
        if status in (PASS, NA, NEEDS_ROOT):
            out.say("%s %s: %s" % (tag, chk.name, detail), colors[status])
            continue
        out.say("%s %s" % (tag, chk.name), colors[status])
        out.say("       Expected: %s" % chk.expected)
        out.say("       Found:    %s" % detail)
        out.say("       Why:      %s" % chk.why)
        if chk.audit_only:
            out.say("       Not fixed by baseline.py remediate: %s" % chk.audit_only)
    out.say()
    out.say("%d checks: %d passed, %d failed, %d could not be verified, %d need root, %d not applicable."
            % (len(CHECKS), counts[PASS], counts[FAIL], counts[UNKNOWN], counts[NEEDS_ROOT], counts[NA]))
    if counts[FAIL] + counts[UNKNOWN] > 0:
        out.say("Computer is NOT secure: %d setting(s) do not match the baseline or could not be verified."
                % (counts[FAIL] + counts[UNKNOWN]), "red")
        code = 1
    elif counts[NEEDS_ROOT] > 0:
        out.say("Audit incomplete: %d check(s) need root. Run: %s audit" % (counts[NEEDS_ROOT], RUN_HINT), "cyan")
        code = 2
    else:
        out.say("Computer is secure.", "green")
        code = 0
    write_log(out, ctx)
    return code


# --------------------------------------------------------------------------
# State (rollback snapshot)
# --------------------------------------------------------------------------

def load_state():
    try:
        st = os.lstat(STATE_FILE)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o077:
        raise CheckError("%s is not a root-only file; refusing to use it" % STATE_FILE)
    with open(STATE_FILE, "r", encoding="utf-8") as f:
        state = json.load(f)
    if (not isinstance(state, dict) or state.get("format") != STATE_FORMAT
            or state.get("version") != STATE_VERSION or not isinstance(state.get("settings"), dict)):
        raise CheckError("%s has an unknown format; refusing to use it" % STATE_FILE)
    return state


def save_state(state):
    data = json.dumps(state, indent=1).encode("utf-8")
    write_file_atomic(STATE_FILE, data, 0o600, 0, 0)


def new_state():
    return {"format": STATE_FORMAT, "version": STATE_VERSION, "created": now_iso(),
            "computer": socket.gethostname(), "settings": {}}


def take_lock():
    fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, OSError):
        os.close(fd)
        return None
    return fd


def root_preflight(out):
    problems = []
    if not sys.flags.isolated:
        problems.append("Python must run in isolated mode. Start it as: %s <mode>" % RUN_HINT)
    for what, path in (("this script", os.path.abspath(__file__)), ("the Python interpreter", sys.executable),
                       ("the Python standard library", os.path.dirname(os.__file__))):
        issue = path_issue(path)
        if issue:
            problems.append("%s can be changed without root: %s" % (what, issue))
    if problems:
        out.say("Refusing to run as root:", "red")
        for p in problems:
            out.say("  - %s" % p)
        out.say("Copy the macOS folder to a folder that only root can change, for example:")
        out.say("  sudo mkdir -p /Library/SecurityBaseline")
        out.say("  sudo cp baseline.py %s /Library/SecurityBaseline/" % PROFILE_FILE_NAME)
        out.say("  sudo chown -R root:wheel /Library/SecurityBaseline")
        out.say("  sudo chmod -R go-w /Library/SecurityBaseline")
        out.say("  %s audit   (run it from /Library/SecurityBaseline)" % RUN_HINT)
        return False
    return True


def management_findings():
    r = run([PROFILES, "status", "-type", "enrollment"])
    if r.rc != 0:
        return ["could not read the MDM enrollment state: %s" % clean(r.text, 120)]
    findings, seen = [], False
    for line in r.text.splitlines():
        m = re.match(r"\s*(Enrolled via DEP|MDM enrollment)\s*:\s*(.+?)\s*$", line)
        if m:
            seen = True
            if not m.group(2).lower().startswith("no"):
                findings.append(clean(line, 120))
    if not seen:
        findings.append("unexpected output of profiles status: %s" % clean(r.text, 120))
    return findings


def entry_for(state, setting, chk, original):
    if setting.key in state["settings"]:
        return False
    state["settings"][setting.key] = {
        "kind": setting.kind, "params": setting.p, "label": setting.label(), "check": chk.name,
        "original": original, "first_seen": now_iso(), "first_outcome": None, "last_corrected": None}
    return True


def cmd_remediate(ctx, out):
    header(out, ctx, "remediate")
    _, major = macos_version(ctx)
    if major < BENCHMARK_MAJOR:
        out.say("This script needs macOS %d or later." % BENCHMARK_MAJOR, "red")
        return 4
    findings = management_findings()
    if findings:
        out.say("This Mac looks managed by an organization (or its state could not be read), so nothing is "
                "changed:", "red")
        for f in findings:
            out.say("  - %s" % f)
        return 4
    ensure_root_dir(STATE_DIR)
    lock = take_lock()
    if lock is None:
        out.say("Another remediate or rollback is already running.", "red")
        return 3
    state = load_state() or new_state()
    run_changes = []
    totals = {"ok": 0, "fixed": 0, "notfixed": 0, "skipped": 0, "errors": 0, "pending": 0}
    notes = []
    for chk in CHECKS:
        status, detail = evaluate(chk, ctx)
        if status == NA:
            continue
        if chk.audit_only:
            if status in (FAIL, UNKNOWN):
                out.say("[NOT REMEDIATED] %s: %s" % (chk.name, chk.audit_only), "yellow")
                totals["skipped"] += 1
            continue
        try:
            plan = chk.plan(ctx)
            currents = [s.read(ctx) for s, _ in plan]
        except NotRemediable as e:
            if status != PASS:
                out.say("[NOT REMEDIATED] %s: %s" % (chk.name, e), "yellow")
                totals["skipped"] += 1
            continue
        except Exception as e:
            out.say("[ERROR] %s: could not read the current state: %s" % (chk.name, clean(e, 200)), "red")
            totals["errors"] += 1
            continue
        new_keys = [s.key for (s, _), c in zip(plan, currents) if entry_for(state, s, chk, c)]
        if new_keys:
            save_state(state)
        if status == PASS:
            for k in new_keys:
                state["settings"][k]["first_outcome"] = "AlreadyInExpectedState"
            totals["ok"] += 1
            continue
        restart_before = len(ctx.restart_notes)
        changed, error, pending = [], None, False
        for (s, target), current in zip(plan, currents):
            if not s.needs_change(current, target):
                continue
            try:
                s.write(ctx, target)
                ctx.invalidate()
                changed.append((s, current, s.read(ctx)))
            except PendingApproval:
                pending = True
                break
            except Exception as e:
                error = clean(e, 200)
                break
        ctx.invalidate()
        status2, detail2 = evaluate(chk, ctx)
        outcome = "Corrected" if status2 == PASS else "NotCorrected"
        for k in new_keys:
            state["settings"][k]["first_outcome"] = outcome
        if outcome == "Corrected":
            for s, _ in plan:
                state["settings"][s.key]["last_corrected"] = now_iso()
        save_state(state)
        run_changes.extend((chk, s, before, after) for s, before, after in changed)
        if outcome == "Corrected":
            totals["fixed"] += 1
            out.say("[FIXED] %s: %s" % (chk.name, detail2), "green")
            if chk.note and chk.note not in notes:
                notes.append(chk.note)
        elif pending:
            totals["pending"] += 1
            out.say("[APPROVAL NEEDED] %s: install the %s profile" % (chk.name, PROFILE_NAME), "yellow")
        elif len(ctx.restart_notes) > restart_before and not error:
            totals["fixed"] += 1
            out.say("[FIXED, RESTART NEEDED] %s: %s" % (chk.name, detail2), "yellow")
        else:
            totals["notfixed"] += 1
            out.say("[NOT FIXED] %s: %s%s" % (chk.name, detail2, (" (%s)" % error) if error else ""), "red")
    save_state(state)
    out.say()
    out.say("Fixed: %d, already correct: %d, waiting for profile approval: %d, not fixed: %d, "
            "not remediated on purpose: %d, errors: %d"
            % (totals["fixed"], totals["ok"], totals["pending"], totals["notfixed"], totals["skipped"],
               totals["errors"]))
    for n in notes + ctx.restart_notes + ([ctx.note_profile] if ctx.note_profile else []):
        out.say("Note: %s" % n, "yellow")
    if run_changes:
        out.say("Report of the applied changes: %s" % write_report(run_changes))
    else:
        out.say("No change report was written, because this run changed no settings.")
    out.say("Saved original values: %s (undo with: %s rollback)" % (STATE_FILE, RUN_HINT))
    out.say("Run the audit again to verify: %s audit" % RUN_HINT)
    return 0 if totals["notfixed"] + totals["errors"] + totals["pending"] == 0 else 1


def md(text):
    return clean(text, 120).replace("|", "\\|")


def write_report(changes):
    path = os.path.join(STATE_DIR, "Remediation-report-%s.md" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    lines = ["# Security Baseline remediation report", "",
             "Computer: %s, %s" % (md(socket.gethostname()), now_iso()), "",
             "| Check | Setting | Old value | New value | Why |", "|---|---|---|---|---|"]
    for chk, s, before, after in changes:
        lines.append("| %s | %s | %s | %s | %s |" % (md(chk.name), md(s.label()), md(s.show(before)),
                                                     md(s.show(after)), md(chk.why)))
    write_file_atomic(path, ("\n".join(lines) + "\n").encode("utf-8"), 0o600, 0, 0)
    return path


def cmd_analyze(ctx, out):
    header(out, ctx, "analyze")
    state = load_state()
    if not state:
        out.say("No saved state: %s does not exist." % STATE_FILE)
        return 0
    differ = 0
    for key, e in state["settings"].items():
        try:
            s = make_setting(e.get("kind"), e.get("params"))
            label = s.label()
        except Exception:
            out.say("%s: unreadable entry" % clean(key, 80), "yellow")
            differ += 1
            continue
        try:
            now = s.read(ctx)
            now_text = s.show(now)
            same = s.same(now, e.get("original"))
        except Gone as g:
            now_text, same = "gone (%s)" % clean(g, 60), False
        except Exception:
            now_text, same = "unknown", False
        line = "%s  %s -> %s" % (clean(label, 90), s.show(e.get("original")), now_text)
        out.say(line, None if same else "yellow")
        differ += 0 if same else 1
    out.say()
    out.say("%d saved setting(s), %d differ from the original value." % (len(state["settings"]), differ))
    return 0


def cmd_rollback(ctx, out):
    header(out, ctx, "rollback")
    ensure_root_dir(STATE_DIR)
    lock = take_lock()
    if lock is None:
        out.say("Another remediate or rollback is already running.", "red")
        return 3
    state = load_state()
    if not state:
        out.say("Nothing to roll back.")
        return 0
    failures, restored = [], 0
    for key, e in reversed(list(state["settings"].items())):
        try:
            s = make_setting(e.get("kind"), e.get("params"))
        except Exception as ex:
            failures.append("%s: %s" % (clean(key, 80), clean(ex, 100)))
            continue
        original = e.get("original")
        try:
            current = s.read(ctx)
            if s.same(current, original):
                continue
            s.write(ctx, original)
            ctx.invalidate()
            after = s.read(ctx)
            if not s.same(after, original):
                failures.append("%s: still %s" % (s.label(), s.show(after)))
                continue
            out.say("Rolled back %s from %s to %s" % (s.label(), s.show(current), s.show(original)), "green")
            restored += 1
        except Gone as g:
            out.say("[SKIPPED] %s: %s" % (s.label(), clean(g, 100)), "yellow")
        except Exception as ex:
            failures.append("%s: %s" % (s.label(), clean(ex, 160)))
    out.say()
    if failures:
        out.say("Rollback incomplete. Nothing was deleted; fix the cause and run rollback again:", "red")
        for f in failures:
            out.say("  - %s" % f)
        return 1
    os.unlink(STATE_FILE)
    out.say("Rollback complete: %d setting(s) restored. The saved state was deleted." % restored, "green")
    for n in ctx.restart_notes:
        out.say("Note: %s" % n, "yellow")
    out.say("Restart the Mac so that every restored setting takes effect.")
    return 0


HELP = """macOS Security Baseline %s - %s (selected Level 1)

  /usr/bin/python3 -I baseline.py audit          Read-only audit. Without sudo, checks that need root are skipped.
  sudo /usr/bin/python3 -I baseline.py audit     Full audit.
  sudo /usr/bin/python3 -I baseline.py remediate Fix settings that do not match. Saves the original values first.
  sudo /usr/bin/python3 -I baseline.py analyze   List the saved settings: original -> now.
  sudo /usr/bin/python3 -I baseline.py rollback  Restore the saved original values.
  /usr/bin/python3 -I baseline.py help           Show this text.
  python3 baseline.py export-profile <file>      Maintainers: write the configuration profile from this script.

Exit codes: 0 secure or done, 1 failures (audit) or steps that failed, 2 audit incomplete (needs root),
3 another remediate or rollback is running, 4 refused (not root, unsafe folder, managed Mac, old macOS).
Files: %s (saved state and reports), %s (audit log with sudo),
~/Library/Logs/SecurityBaseline (audit log without sudo).
""" % (VERSION, BENCHMARK, STATE_DIR, ROOT_LOG_DIR)


def cmd_export_profile(path):
    """Maintainer tool: writes SecurityBaseline.mobileconfig from PROFILE_CHECKS. Runs on any OS, never as root."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print("export-profile does not run as root.")
        return 4
    if os.path.islink(path):
        print("%s is a symbolic link; refusing to write it." % path)
        return 4
    with open(path, "wb") as f:
        f.write(profile_bytes())
    print("Wrote %s (profile UUID %s)." % (path, profile_dict()["PayloadUUID"]))
    return 0


def main(argv):
    mode = argv[1].lower() if len(argv) > 1 else "audit"
    if mode in ("help", "-h", "--help", "?", "-?", "/?", "-help"):
        sys.stdout.write(HELP)
        return 0
    if mode == "export-profile" and len(argv) == 3:
        return cmd_export_profile(argv[2])
    if mode not in ("audit", "remediate", "analyze", "rollback") or len(argv) > 2:
        sys.stdout.write(HELP)
        return 4
    if sys.platform != "darwin":
        print("This script runs on macOS only.")
        return 4
    ctx = Context()
    ctx.mode = mode
    out = Out()
    if ctx.is_root and not root_preflight(out):
        return 4
    if mode == "audit":
        return cmd_audit(ctx)
    if not ctx.is_root:
        print("'%s' needs root. Run: %s %s" % (mode, RUN_HINT, mode))
        return 4
    try:
        return {"remediate": cmd_remediate, "analyze": cmd_analyze, "rollback": cmd_rollback}[mode](ctx, out)
    except CheckError as e:
        out.say("Stopped: %s" % clean(e, 300), "red")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
