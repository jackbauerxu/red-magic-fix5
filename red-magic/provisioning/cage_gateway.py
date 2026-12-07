"""Deploy an owned gateway in a ready Cage Linux guest.

Only the fixed Cage ``run`` channel is used. Source and credentials travel over
stdin; a detached guest job survives a lost host terminal. An uncertain job is
never restarted automatically. This module does not change Cage networking.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from integrations import cage
from provisioning.common import ActionRequired, SetupError, path


GATEWAY_ROOT = "/opt/red-magic-gateway"
TASK_ROOT = "/opt/red-magic-local"
MAX_TRANSFER = 48 * 1024 * 1024
MAX_SOURCE = 16 * 1024 * 1024
MAX_RESPONSE = 64 * 1024
MARKER = "RED_MAGIC_LOCAL_GATEWAY_V1 "
VALUE_FLAGS = {
    "--domain", "--cloudflare", "--zone-id", "--user", "--model",
    "--daily-tokens", "--monthly-cost", "--max-concurrency", "--rpm",
    "--updates", "--update-hour", "--update-minute", "--proxy-group",
    "--route-release-sha", "--tunnel-protocol", "--local-port",
}
SWITCH_FLAGS = {"--skip-network", "--allow-stale-rules"}
SECRET_FLAGS = {"anthropic_api": "--anthropic-api-key-file",
                "cloudflare_api": "--cloudflare-api-token-file",
                "tunnel_token": "--tunnel-token-file"}
ROOT_FILES = {"bootstrap.sh", "install.sh", "oneclick.py", "gateway.py", "multiuser.py",
              "plugins.py", "updates.py", "easy.py", "Start.command", "tenant_ingress.py",
              "usage_report.py", "config.example.json", "LICENSE", "LICENSE.md",
              "LICENSE.txt", ".gitignore"}
SOURCE_DIRS = {"clients", "integrations", "provisioning", "packaging", "tests"}
EXACT_FILES = {"integrations/upstreams.lock.json", "integrations/cc_gateway_LICENSE.txt"}


class CageGatewayError(SetupError):
    """A credential-free local gateway error."""


def _identity(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{32}", value):
        raise CageGatewayError("本地网关安装身份无效。")
    return value


def _arguments(values):
    if not isinstance(values, list) or len(values) > 60:
        raise CageGatewayError("本地网关服务端参数无效。")
    result, seen = [], set()
    index = 0
    while index < len(values):
        flag = values[index]
        if not isinstance(flag, str) or flag in seen or flag not in VALUE_FLAGS | SWITCH_FLAGS:
            raise CageGatewayError("本地网关参数包含不允许的操作或重复设置。")
        seen.add(flag)
        result.append(flag)
        index += 1
        if flag in VALUE_FLAGS:
            if index >= len(values):
                raise CageGatewayError("本地网关参数缺少值。")
            value = values[index]
            if (not isinstance(value, str) or not value or len(value) > 512
                    or value.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in value)):
                raise CageGatewayError("本地网关参数值无效。")
            if flag == "--tunnel-protocol" and value != "http2" or flag == "--local-port" and value != "18443":
                raise CageGatewayError("独立虚拟机网关固定使用 HTTP/2 和 18443 本机端口。")
            result.append(value)
            index += 1
    if not {"--domain", "--user"}.issubset(seen):
        raise CageGatewayError("本地网关需要域名和首用户名称。")
    for flag, value in (("--tunnel-protocol", "http2"), ("--local-port", "18443")):
        if flag not in seen:
            result.extend([flag, value])
    return result


def _allowed(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._/-]+", name):
        return False
    parts = name.split("/")
    if any(part in {"", ".", "..", "__pycache__", ".git", ".venv", "secrets", "state", "runtime", "backups"} for part in parts):
        return False
    if len(parts) == 1:
        return name in ROOT_FILES or name.endswith(".md")
    return (name in EXACT_FILES or parts[0] in SOURCE_DIRS and name.endswith(".py")
            or parts[0] == "docs" and name.endswith(".md"))


def source_bundle(source):
    """Read only the checked source manifest, excluding every runtime file."""
    source = path(source)
    manifest_path = path(source / "SHA256SUMS")
    if not stat.S_ISREG(manifest_path.lstat().st_mode):
        raise CageGatewayError("安装包缺少普通文件形式的校验清单。")
    manifest = manifest_path.read_bytes()
    if len(manifest) > 256 * 1024:
        raise CageGatewayError("源码校验清单过大。")
    files, seen, total = [], set(), len(manifest)
    try:
        for line in manifest.decode("utf-8").splitlines():
            digest, separator, name = line.partition("  ")
            if not separator or not re.fullmatch(r"[a-f0-9]{64}", digest) or not _allowed(name) or name in seen:
                raise CageGatewayError("安装包源码清单包含不允许的路径或重复内容。")
            item = path(source / name)
            if not stat.S_ISREG(item.lstat().st_mode) or item.stat().st_size > 8 * 1024 * 1024:
                raise CageGatewayError("安装包源码文件类型或大小不正确。")
            with os.fdopen(os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                raw = stream.read(8 * 1024 * 1024 + 1)
            if hashlib.sha256(raw).hexdigest() != digest:
                raise CageGatewayError("安装包源码 SHA256 校验失败。")
            total += len(raw)
            if total > MAX_SOURCE:
                raise CageGatewayError("安装包源码超过传输上限。")
            files.append({"name": name, "sha256": digest, "data": base64.b64encode(raw).decode("ascii")})
            seen.add(name)
    except (OSError, UnicodeError):
        raise CageGatewayError("无法安全读取安装包源码。") from None
    if not {"oneclick.py", "gateway.py", "bootstrap.sh", "install.sh"}.issubset(seen):
        raise CageGatewayError("安装包源码缺少必要安装入口。")
    return {"manifest": manifest.decode("utf-8"), "digest": hashlib.sha256(manifest).hexdigest(), "files": files}


# A tiny privileged supervisor, installed as a root-only file in the guest.
# Its argv contains only its fixed program path and non-secret attempt identity.
WORKER_SOURCE = r'''import fcntl, json, os, pathlib, subprocess, sys, tempfile, time
BASE = pathlib.Path("/opt/red-magic-local")
GATEWAY = pathlib.Path("/opt/red-magic-gateway")
def read(p):
    return json.loads(p.read_bytes())
def save(p, value):
    fd, tmp = tempfile.mkstemp(prefix=".receipt-", dir=p.parent)
    with os.fdopen(fd, "w") as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump(value, out, sort_keys=True)
        out.flush(); os.fsync(out.fileno())
    os.replace(tmp, p)
def fingerprint(pid):
    raw = pathlib.Path("/proc/%s/stat" % pid).read_text()
    return [pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip(), raw.rsplit(")", 1)[1].split()[19]]
def main():
    os.umask(0o077)
    attempt = sys.argv[1]
    with open(BASE / "operation.lock", "a+") as mutex:
        fcntl.flock(mutex, fcntl.LOCK_EX)
        receipt = read(BASE / "job.json")
        if receipt.get("attempt") != attempt or receipt.get("status") != "starting":
            return 1
        receipt.update(status="running", pid=os.getpid(), fingerprint=fingerprint(os.getpid()))
        save(BASE / "job.json", receipt)
    # This separate lock survives for the whole privileged deployment.
    with open(BASE / "worker.lock", "a+") as worker_lock:
        fcntl.flock(worker_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        plan = read(BASE / "installation.json")
        code = 1
        try:
            env = os.environ.copy()
            for key in list(env):
                upper = key.upper()
                if upper.startswith(("PYTHON", "ANTHROPIC_", "CLAUDE_", "CAGE_CLAUDE_")) or upper in {"BASH_ENV", "ENV", "CDPATH"}:
                    env.pop(key, None)
            env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
            command = [sys.executable, "-E", "-s", str(BASE / "source" / "oneclick.py"), "server",
                "--root", str(GATEWAY), "--mode", "tunnel", "--no-prompt", "--simple", *plan["server_args"]]
            secret_flags = {"anthropic_api": "--anthropic-api-key-file", "cloudflare_api": "--cloudflare-api-token-file", "tunnel_token": "--tunnel-token-file"}
            for name in secret_flags:
                target = BASE / "secrets" / name
                if target.is_file(): command.extend([secret_flags[name], str(target)])
            # Dependencies use the guest's configured, isolated network path.
            if subprocess.run(["/bin/sh", "-c", "command -v gpg >/dev/null && test -s /etc/ssl/certs/ca-certificates.crt"], env=env).returncode:
                if subprocess.run(["apt-get", "update"], env=env).returncode: raise RuntimeError()
                if subprocess.run(["apt-get", "install", "-y", "ca-certificates", "gnupg"], env=env).returncode: raise RuntimeError()
            code = subprocess.run(command, env=env, stdin=subprocess.DEVNULL).returncode
        except BaseException:
            code = 1
        with open(BASE / "operation.lock", "a+") as mutex:
            fcntl.flock(mutex, fcntl.LOCK_EX)
            current = read(BASE / "job.json")
            if current.get("attempt") != attempt: return 1
            current.update(status="complete" if code == 0 else "action_required" if code == 10 else "failed", exit_code=code, finished=int(time.time()))
            save(BASE / "job.json", current)
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
'''


GUEST_SOURCE = "WORKER_SOURCE = " + repr(WORKER_SOURCE) + "\n" + r'''
import base64, fcntl, hashlib, json, os, pathlib, platform, re, secrets, shutil, socket, stat, subprocess, sys, tempfile, time
BASE = pathlib.Path("/opt/red-magic-local")
GATEWAY = pathlib.Path("/opt/red-magic-gateway")
MARKER = "RED_MAGIC_LOCAL_GATEWAY_V1 "
MAX = 48 * 1024 * 1024
VALUES = {"--domain", "--cloudflare", "--zone-id", "--user", "--model", "--daily-tokens", "--monthly-cost", "--max-concurrency", "--rpm", "--updates", "--update-hour", "--update-minute", "--proxy-group", "--route-release-sha", "--tunnel-protocol", "--local-port"}
SWITCHES = {"--skip-network", "--allow-stale-rules"}
ROOT_FILES = {"bootstrap.sh", "install.sh", "oneclick.py", "gateway.py", "multiuser.py", "plugins.py", "updates.py", "easy.py", "Start.command", "tenant_ingress.py", "usage_report.py", "config.example.json", "LICENSE", "LICENSE.md", "LICENSE.txt", ".gitignore"}
DIRS = {"clients", "integrations", "provisioning", "packaging", "tests"}
EXACT = {"integrations/upstreams.lock.json", "integrations/cc_gateway_LICENSE.txt"}
class Failure(Exception): pass
def require(condition, code):
    if not condition: raise Failure(code)
def parse(raw):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            require(k not in result, "invalid_json")
            result[k] = v
        return result
    value = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(Failure("invalid_json")))
    require(isinstance(value, dict), "invalid_json")
    return value
def chain(target):
    for item in (target, *target.parents):
        if item.exists() or item.is_symlink():
            info = item.lstat()
            require(not stat.S_ISLNK(info.st_mode), "unsafe_path")
            require(info.st_uid == 0 and not info.st_mode & 0o022, "unsafe_owner")
def read(target, optional=False, limit=1024*1024):
    chain(target)
    try: fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if optional: return None
        raise Failure("missing_state")
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o077, "unsafe_state")
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "oversized_state")
    return raw
def save(target, raw):
    chain(target)
    if target.exists(): read(target, limit=8*1024*1024)
    fd, tmp = tempfile.mkstemp(prefix=".local-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600); stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def save_json(target, value): save(target, json.dumps(value, sort_keys=True, allow_nan=False).encode())
def allowed(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._/-]+", name): return False
    parts = name.split("/")
    if any(p in {"", ".", "..", "__pycache__", ".git", ".venv", "secrets", "state", "runtime", "backups"} for p in parts): return False
    return (len(parts) == 1 and (name in ROOT_FILES or name.endswith(".md")) or name in EXACT or len(parts)>1 and (parts[0] in DIRS and name.endswith(".py") or parts[0]=="docs" and name.endswith(".md")))
def source_files(bundle):
    require(isinstance(bundle, dict) and set(bundle)=={"manifest", "digest", "files"}, "invalid_source")
    require(isinstance(bundle["manifest"], str) and len(bundle["manifest"]) <= 256*1024, "invalid_manifest")
    manifest = bundle["manifest"].encode()
    require(hashlib.sha256(manifest).hexdigest() == bundle["digest"], "source_digest")
    expected = {}
    for line in bundle["manifest"].splitlines():
        digest, separator, name = line.partition("  ")
        require(separator and re.fullmatch(r"[a-f0-9]{64}", digest) and allowed(name) and name not in expected, "invalid_manifest")
        expected[name] = digest
    require({"oneclick.py", "gateway.py", "install.sh", "bootstrap.sh"} <= set(expected), "incomplete_source")
    require(isinstance(bundle["files"], list) and len(bundle["files"]) == len(expected) <= 2000, "invalid_source")
    files, total = {}, len(manifest)
    for entry in bundle["files"]:
        require(isinstance(entry, dict) and set(entry)=={"name", "sha256", "data"}, "invalid_source")
        name = entry["name"]
        require(isinstance(name, str) and name in expected and name not in files and entry["sha256"] == expected[name], "invalid_source")
        raw = base64.b64decode(entry["data"], validate=True)
        total += len(raw)
        require(len(raw)<=8*1024*1024 and total<=16*1024*1024 and hashlib.sha256(raw).hexdigest()==expected[name], "source_digest")
        files[name]=raw
    files["SHA256SUMS"] = manifest
    return files
def arguments(values):
    require(isinstance(values,list) and len(values)<=60, "invalid_arguments")
    out={}; i=0
    while i<len(values):
        flag=values[i]; i+=1
        require(isinstance(flag,str) and flag not in out and flag in VALUES|SWITCHES, "invalid_arguments")
        if flag in SWITCHES: out[flag]=True; continue
        require(i<len(values), "invalid_arguments")
        value=values[i]; i+=1
        require(isinstance(value,str) and value and len(value)<=512 and not value.startswith("-") and not any(ord(c)<32 or ord(c)==127 for c in value), "invalid_arguments")
        out[flag]=value
    require(out.get("--tunnel-protocol")=="http2" and out.get("--local-port")=="18443", "invalid_network_policy")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}",out.get("--user","")), "invalid_user")
    require(re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?",out.get("--domain","")) and "." in out["--domain"], "invalid_domain")
    return out
def identity(request):
    value=request.get("installation_id")
    require(isinstance(value,str) and re.fullmatch(r"[a-f0-9]{32}",value), "invalid_identity")
    return value
def plan_for(request):
    raw=read(BASE/"installation.json",optional=True)
    if raw is None: return None
    plan=parse(raw)
    require(plan.get("installation_id")==identity(request) and plan.get("schema")==1, "identity_mismatch")
    arguments(plan.get("server_args"))
    return plan
def fingerprint(pid):
    raw=pathlib.Path("/proc/%s/stat" % pid).read_text()
    return [pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip(),raw.rsplit(")",1)[1].split()[19]]
def alive(job):
    try:
        pid=job.get("pid")
        return type(pid) is int and pid>1 and fingerprint(pid)==job.get("fingerprint")
    except (OSError,ValueError,IndexError): return False
def connection(plan):
    opts=arguments(plan["server_args"])
    journal=parse(read(pathlib.Path(str(GATEWAY)+".installer")/"installer.json"))
    require(journal.get("role")=="server" and journal.get("identity")==str(GATEWAY) and journal.get("status")=="complete", "server_not_complete")
    server_plan=journal.get("plan",{})
    require(server_plan.get("root")==str(GATEWAY) and server_plan.get("user")==opts["--user"] and server_plan.get("domain")==opts["--domain"] and server_plan.get("mode")=="tunnel", "server_identity_mismatch")
    doc=parse(read(pathlib.Path(str(GATEWAY)+".installer")/"clients"/(opts["--user"]+".connection.json"),limit=32768))
    require(set(doc)=={"schema","kind","name","url","model","key"} and doc["schema"]==1 and doc["kind"]=="claude-gateway-connection" and doc["name"]==opts["--user"] and doc["url"]=="https://"+opts["--domain"], "connection_mismatch")
    require(isinstance(doc["key"],str) and 1<=len(doc["key"])<=8192 and all(32<ord(c)<127 for c in doc["key"]) and isinstance(doc["model"],str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+\-]{0,255}",doc["model"]), "invalid_connection")
    return doc
def credentials_ready(plan):
    opts=arguments(plan["server_args"])
    names=("anthropic_api","tunnel_token" if opts.get("--cloudflare")=="token" else "cloudflare_api")
    for name in names:
        raw=read(BASE/"secrets"/name,optional=True,limit=16384)
        if not raw or not all(32<c<127 for c in raw): return False
    return True
def status(plan):
    if plan is None: return {"status":"absent","credentials_ready":False}
    ready=credentials_ready(plan)
    raw=read(BASE/"job.json",optional=True)
    if raw is None:
        outcome="unknown" if GATEWAY.exists() or pathlib.Path(str(GATEWAY)+".installer").exists() else "prepared"
        return {"status":outcome,"installation_id":plan["installation_id"],"source_digest":plan["source_digest"],"server_args":plan["server_args"],"credentials_ready":ready}
    job=parse(raw)
    require(job.get("installation_id")==plan["installation_id"] and job.get("status") in {"starting","running","complete","failed","action_required"}, "invalid_job")
    result={k:job[k] for k in ("status","attempt","exit_code","installation_id") if k in job}
    result.update(gateway_root=str(GATEWAY),log_file=str(BASE/"install.log"),inference_tested=False,source_digest=plan["source_digest"],server_args=plan["server_args"],toolkit_directory=str(BASE/"source"),credentials_ready=ready)
    if job["status"] in {"starting","running"}:
        if not alive(job):
            if job["status"]=="starting" and time.time()-job.get("started",0)<60:
                result["status"]="starting"
            else: result["status"]="unknown"
    if job["status"]=="complete":
        require(job.get("exit_code")==0, "invalid_job")
        doc=connection(plan)
        result.update(endpoint=doc["url"],user=doc["name"],model=doc["model"],connection_file=str(pathlib.Path(str(GATEWAY)+".installer")/"clients"/(doc["name"]+".connection.json")),current_service_verified=False)
    return result
def preflight():
    require(os.geteuid()==0 and platform.system()=="Linux" and sys.version_info>=(3,10), "unsupported_guest")
    values={}
    for line in pathlib.Path("/etc/os-release").read_text().splitlines():
        if "=" in line:
            k,v=line.split("=",1); values[k]=v.strip('"')
    require(values.get("ID") in {"ubuntu","debian"}, "unsupported_guest")
    machine=platform.machine()
    require(machine in {"x86_64","aarch64","arm64"}, "unsupported_architecture")
    require(pathlib.Path("/run/systemd/system").is_dir() and shutil.which("apt-get") and shutil.which("systemctl"), "guest_system_services_unavailable")
    check_container()
    return {"status":"preflight_ready","os":values["ID"],"architecture":"arm64" if machine in {"aarch64","arm64"} else "amd64","python":"%d.%d"%sys.version_info[:2],"sudo_verified":True,"container_check_passed":True,"tunnel_protocol":"http2","gateway_root":str(GATEWAY)}
def check_container():
    binary=shutil.which("systemd-detect-virt")
    require(binary is not None,"guest_virtualization_unknown")
    try:
        result=subprocess.run([binary,"--container"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
    except (OSError,subprocess.SubprocessError): raise Failure("guest_virtualization_unknown")
    require(result.returncode==1,"guest_container_not_supported" if result.returncode==0 else "guest_virtualization_unknown")
def check_ports():
    for port in (18443,3430,12000):
        with socket.socket() as sock:
            sock.settimeout(.25)
            require(sock.connect_ex(("127.0.0.1",port))!=0, "guest_port_in_use")
def check_service(plan):
    require(plan is not None and status(plan)["status"]=="complete","server_not_complete")
    manifest=read(BASE/"source"/"SHA256SUMS",limit=256*1024)
    require(hashlib.sha256(manifest).hexdigest()==plan["source_digest"],"installed_source_changed")
    for line in manifest.decode().splitlines():
        digest,separator,name=line.partition("  ")
        require(separator and allowed(name) and hashlib.sha256(read(BASE/"source"/name,limit=8*1024*1024)).hexdigest()==digest,"installed_source_changed")
    opts=arguments(plan["server_args"])
    try:
        completed=subprocess.run([sys.executable,"-E","-s",str(BASE/"source"/"gateway.py"),"--root",str(GATEWAY),"doctor","--external","--user",opts["--user"]],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180,check=False)
    except (OSError,subprocess.SubprocessError): raise Failure("service_check_failed")
    require(completed.returncode==0,"service_check_failed")
    doc=connection(plan)
    return {"status":"checked","installation_id":plan["installation_id"],"endpoint":doc["url"],"user":doc["name"],"model":doc["model"],"inference_tested":False,"current_service_verified":True,"gateway_root":str(GATEWAY),"toolkit_directory":str(BASE/"source")}
def materialize_source(files,repair_missing):
    root=BASE/"source"
    chain(root)
    if root.exists():
        for directory,dirs,names in os.walk(root,followlinks=False):
            for name in dirs+names: chain(pathlib.Path(directory)/name)
            for name in names:
                require((pathlib.Path(directory)/name).relative_to(root).as_posix() in files,"unexpected_source_file")
    elif repair_missing: root.mkdir(mode=0o700)
    else: raise Failure("installed_source_changed")
    for name,raw in files.items():
        target=root/name
        before=read(target,optional=repair_missing,limit=8*1024*1024)
        if before is None and repair_missing:
            chain(target.parent)
            target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            save(target,raw)
        else: require(before==raw,"installed_source_changed")
def prepare(request):
    supplied=request.get("source")
    files=source_files(supplied)
    opts=arguments(request.get("server_args"))
    values=request.get("credentials")
    require(isinstance(values,dict) and set(values)<={"anthropic_api","cloudflare_api","tunnel_token"}, "invalid_credentials")
    for key,value in values.items():
        require(isinstance(value,str) and 1<=len(value)<=16384 and all(32<ord(c)<127 for c in value), "invalid_credentials")
    existing=plan_for(request)
    if existing is not None:
        require(existing.get("source_digest")==supplied["digest"] and existing.get("server_args")==request["server_args"], "plan_changed")
        repair_missing=read(BASE/"job.json",optional=True) is None and not GATEWAY.exists() and not pathlib.Path(str(GATEWAY)+".installer").exists()
        materialize_source(files,repair_missing)
    else:
        require(not GATEWAY.exists() and not pathlib.Path(str(GATEWAY)+".installer").exists(), "unowned_gateway_exists")
        check_ports()
        require(not any(p.name not in {"operation.lock"} for p in BASE.iterdir()), "unowned_task_exists")
        existing={"schema":1,"installation_id":identity(request),"source_digest":supplied["digest"],"server_args":request["server_args"]}
        # A durable identity lets an interrupted transfer fill only missing
        # checked source bytes, before any deployment job has ever existed.
        save_json(BASE/"installation.json",existing)
        repair_missing=True
        materialize_source(files,True)
    if repair_missing:
        chain(BASE/"secrets")
        (BASE/"secrets").mkdir(mode=0o700,exist_ok=True)
        previous=read(BASE/"worker.py",optional=True)
        if previous is None: save(BASE/"worker.py",WORKER_SOURCE.encode())
        else: require(previous==WORKER_SOURCE.encode(),"worker_changed")
    current=status(existing)
    if current["status"] in {"complete","starting","running","unknown"}: return current
    require(current["status"] in {"prepared","failed","action_required"}, "invalid_job")
    for key,value in values.items(): save(BASE/"secrets"/key,value.encode())
    # Credentials may be supplied again only after an explicit failed attempt.
    # Existing oneclick receipts retain the upstream/user/DNS identities.
    require(read(BASE/"worker.py")==WORKER_SOURCE.encode(), "worker_changed")
    attempt=secrets.token_hex(16)
    job={"schema":1,"installation_id":identity(request),"attempt":attempt,"status":"starting","started":int(time.time())}
    save_json(BASE/"job.json",job)
    log_fd=os.open(BASE/"install.log",os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        require(stat.S_ISREG(os.fstat(log_fd).st_mode) and os.fstat(log_fd).st_uid==0 and not os.fstat(log_fd).st_mode&0o077,"unsafe_log")
        with os.fdopen(log_fd,"ab",closefd=False) as log:
            worker=subprocess.Popen([sys.executable,"-I",str(BASE/"worker.py"),attempt],stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True,close_fds=True)
        job.update(pid=worker.pid,fingerprint=fingerprint(worker.pid))
        save_json(BASE/"job.json",job)
    except OSError:
        job.update(status="failed",exit_code=1)
        save_json(BASE/"job.json",job)
        raise Failure("worker_start_failed")
    finally: os.close(log_fd)
    return status(existing)
def handle(request):
    require(request.get("schema")==1,"protocol_mismatch")
    operation=request.get("operation")
    require(operation in {"preflight","start","status","connection","check"},"unsupported_operation")
    preflight_result=preflight()
    if operation=="preflight": return preflight_result
    identity(request)
    chain(BASE); chain(GATEWAY)
    if not BASE.exists():
        if operation in {"status","connection","check"}: return {"status":"absent"}
        BASE.mkdir(mode=0o700)
    require(BASE.stat().st_mode&0o077==0,"unsafe_state")
    mutex=BASE/"operation.lock"
    if mutex.exists(): read(mutex)
    fd=os.open(mutex,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode) and os.fstat(fd).st_uid==0,"unsafe_lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if operation=="start": return prepare(request)
        plan=plan_for(request)
        if operation=="status": return status(plan)
        if operation=="check": return check_service(plan)
        require(plan is not None and status(plan)["status"]=="complete","server_not_complete")
        return {"status":"connection_ready","connection":connection(plan)}
    finally: os.close(fd)
def main():
    os.umask(0o077)
    try:
        raw=sys.stdin.buffer.read(MAX+1)
        require(len(raw)<=MAX,"oversized_request")
        reply=handle(parse(raw))
    except BlockingIOError: reply={"status":"busy","reason":"operation_busy"}
    except Failure as error: reply={"status":"error","reason":str(error)}
    except BaseException: reply={"status":"error","reason":"guest_operation_failed"}
    print(MARKER+json.dumps(reply,separators=(",",":"),allow_nan=False))
if __name__=="__main__": main()
'''


REASONS = {
    "unsupported_guest": "需要 Ubuntu/Debian Linux、Python 3.10+ 及客机 sudo 权限。",
    "unsupported_architecture": "客机架构不受支持。",
    "guest_system_services_unavailable": "客机需要 systemd、apt-get 和 systemctl。",
    "guest_container_not_supported": "此工作台使用容器后端；本地网关需要独立 Linux 虚拟机，不在容器内继续安装 Docker。",
    "guest_virtualization_unknown": "无法确认客机是否为容器后端，已停止安装 Docker。",
    "guest_port_in_use": "客机的 18443、3430 或 12000 端口已被其他服务占用。",
    "identity_mismatch": "客机安装目录已属于另一安装身份，未接管。",
    "plan_changed": "客机原安装参数或源码版本与本次不同，未覆盖。",
    "installed_source_changed": "客机持久源码缺失或改变，未执行。",
    "unowned_gateway_exists": "客机已有未归属此次安装的网关目录，未覆盖。",
    "unowned_task_exists": "客机任务目录非空但缺少可核验安装记录。",
    "server_not_complete": "客机网关尚未完成安装与检查。",
    "connection_mismatch": "客机连接文件与此次网关身份不符。",
    "server_identity_mismatch": "客机网关安装记录与此次目标不符。",
    "worker_start_failed": "客机后台安装任务未能启动。",
    "service_check_failed": "客机网关实时连通与权限检查未通过，请检查原服务和 Cage 后台网络状态。",
}


def _call(binding, request):
    cage.probe(binding, ready=True)
    raw = json.dumps({"schema": 1, **request}, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > MAX_TRANSFER:
        raise CageGatewayError("本地网关请求超过传输大小限制。")
    try:
        result = subprocess.run([binding["cage_bin"], "run", "sudo", "-n", "python3", "-I", "-c", GUEST_SOURCE],
                                input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=cage._env(binding), timeout=240 if request.get("operation") == "check" else 90, check=False)
    except (OSError, subprocess.SubprocessError):
        raise ActionRequired("客机调用结果暂不明确。请再次运行同一入口查询原任务；未自动提交第二次安装。") from None
    if result.returncode:
        raise ActionRequired("客机执行通道未完成。请在工作台核对 sudo -n 与 Python 3.10+；原始输出未显示。")
    if len(result.stdout) > MAX_RESPONSE:
        raise CageGatewayError("客机响应超过大小限制。")
    lines = [line[len(MARKER):] for line in result.stdout.splitlines() if line.startswith(MARKER.encode())]
    if len(lines) != 1:
        raise ActionRequired("没有收到唯一的客机任务回执，请查询原任务后再继续。")
    try:
        reply = cage._json(lines[0])
    except cage.CageError:
        raise CageGatewayError("客机任务回执无效。") from None
    if reply.get("status") == "error":
        raise ActionRequired(REASONS.get(reply.get("reason"), "客机状态或完整性检查未通过，请保留现有数据并检查原安装。"))
    if reply.get("status") == "busy":
        raise ActionRequired("客机正处理同一安装任务；稍后通过同一入口继续查询。")
    return reply


def preflight(binding):
    result = _call(binding, {"operation": "preflight"})
    if result.get("status") != "preflight_ready":
        raise CageGatewayError("客机未返回明确的部署前检查结果。")
    return result


def status(binding, installation_id):
    result = _call(binding, {"operation": "status", "installation_id": _identity(installation_id)})
    if result.get("status") not in {"absent", "prepared", "starting", "running", "unknown", "complete", "failed", "action_required"}:
        raise CageGatewayError("客机任务状态无效。")
    return result


def read_connection(binding, installation_id):
    result = _call(binding, {"operation": "connection", "installation_id": _identity(installation_id)})
    if result.get("status") != "connection_ready" or not isinstance(result.get("connection"), dict):
        raise ActionRequired("客机尚未生成通过身份检查的连接文件。")
    return result["connection"]


def check(binding, installation_id):
    """Check the running gateway in the guest without a paid model request."""
    result = _call(binding, {"operation": "check", "installation_id": _identity(installation_id)})
    if result.get("status") != "checked" or result.get("current_service_verified") is not True:
        raise ActionRequired("虚拟机内网关未通过本次实时检查。")
    return result


def deploy(binding, *, source, installation_id, server_args, credentials,
           wait_seconds=1800, progress=None):
    """Start or observe one installation; never restart an uncertain outcome."""
    identity = _identity(installation_id)
    values = _arguments(server_args)
    if not isinstance(credentials, dict) or not set(credentials).issubset(SECRET_FLAGS):
        raise CageGatewayError("本地网关凭证类型无效。")
    secrets = {}
    for key, value in credentials.items():
        if value is None:
            continue
        if not isinstance(value, str) or not value or len(value) > 16384 or any(ord(c) <= 32 or ord(c) >= 127 for c in value):
            raise CageGatewayError("本地网关凭证格式无效。")
        secrets[key] = value
    if type(wait_seconds) is not int or not 0 <= wait_seconds <= 86400:
        raise CageGatewayError("客机等待时长无效。")
    bundle = source_bundle(source)
    result = status(binding, identity)
    if result["status"] != "absent" and (result.get("source_digest") != bundle["digest"] or result.get("server_args") != values):
        raise CageGatewayError("客机原安装参数或源码版本与本次不同，未覆盖。")
    if result["status"] in {"absent", "prepared", "failed", "action_required"}:
        result = _call(binding, {"operation": "start", "installation_id": identity,
                                "source": bundle, "server_args": values, "credentials": secrets})
    deadline = time.monotonic() + wait_seconds
    while result.get("status") in {"starting", "running"}:
        if progress:
            progress("Red Magic 虚拟机内正在安装网关；退出终端后，原任务仍会继续。")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ActionRequired("客机安装仍在后台执行，进度已保留；再次运行同一入口会查询原任务。")
        time.sleep(min(5, remaining))
        result = status(binding, identity)
    if result.get("status") == "unknown":
        raise ActionRequired("客机上次安装结果不明，已停止重复提交。请在原虚拟机检查任务和私有安装日志。")
    if result.get("status") in {"failed", "action_required"}:
        raise ActionRequired("客机安装尚未完成。请在原虚拟机查看 /opt/red-magic-local/install.log，处理后从同一入口继续。")
    if result.get("status") != "complete":
        raise CageGatewayError("客机没有返回已完成且通过连接文件检查的安装结果。")
    return result
