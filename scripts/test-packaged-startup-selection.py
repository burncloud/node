#!/usr/bin/env python3
"""Disposable standard-user test: exact portable package -> shell shortcut -> GUI choice and first answer.
Offline CPU archive fixture; actual archive P2P acceptance is separate. Not signed Setup or GPU proof.
"""
import argparse
import csv
import ctypes
from ctypes import wintypes as W
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

# The copied Python can discover registry/global site-packages from the runner.
# Only load browser dependencies installed into the fresh, hash-pinned fixture.
WHEELS = Path(__file__).resolve().parents[1] / "wheels"
if not WHEELS.is_dir() or not sys.flags.isolated or not sys.flags.no_site:
    raise RuntimeError("isolated interpreter and dedicated fixture wheels required")
sys.path.insert(0, str(WHEELS))
from playwright import sync_api as pinned_sync_api
if not Path(pinned_sync_api.__file__).resolve().is_relative_to(WHEELS.resolve()):
    raise RuntimeError("Playwright did not load from pinned fixture wheels")
from playwright.sync_api import expect, sync_playwright

ARCHIVE = "llama-b13799-bin-win-cpu-x64.zip"
ARCHIVE_SHA = "39fec3843d82ad1c0ee7adbcadd5e784af62a380630e02a61325ba42fe9a13f5"
ENGINE_SHA = "3505b00b7efecec68f0141e8e0714ee5ed2343e57d59edd15c69028454c958d6"
CHAT_SHA = "f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def plain(path, directory=False):
    s=path.lstat()
    need((stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1)
         and not getattr(s,"st_file_attributes",0)&0x400,"linked or invalid fixture path")


def api(url,path,timeout=10):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url+path,timeout=timeout) as r:
        return json.load(r)


def local_port():
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]


def listener_pids(port):
    ip=ctypes.WinDLL("iphlpapi",use_last_error=True)
    ip.GetExtendedTcpTable.argtypes=[ctypes.c_void_p,ctypes.POINTER(W.DWORD),W.BOOL,W.ULONG,W.ULONG,W.ULONG]
    ip.GetExtendedTcpTable.restype=W.DWORD
    size=W.DWORD()
    result=ip.GetExtendedTcpTable(None,ctypes.byref(size),False,2,3,0)
    need(result==122 and 4<=size.value<=4*1024*1024,"TCP listener sizing failed")
    buf=ctypes.create_string_buffer(size.value)
    need(ip.GetExtendedTcpTable(buf,ctypes.byref(size),False,2,3,0)==0,"TCP table unavailable")
    raw=buf.raw[:size.value];count=struct.unpack_from("<I",raw)[0]
    need(4+24*count<=len(raw),"invalid listener table")
    return {pid for _,addr,local_port,_,_,pid in struct.iter_unpack("<6I",raw[4:4+24*count])
            if socket.ntohs(local_port&0xffff)==port and socket.inet_ntoa(struct.pack("<I",addr))=="127.0.0.1"}


def make_link(link,binary,work):
    need(not link.exists(),"fixture shortcut collision")
    env={**os.environ,"BC_LINK":str(link),"BC_EXE":str(binary),"BC_WORK":str(work)}
    powershell=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    cmd=("$ErrorActionPreference='Stop';$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:BC_LINK);"
         "$s.TargetPath=$env:BC_EXE;$s.Arguments='serve';$s.WorkingDirectory=$env:BC_WORK;$s.Save();"
         "$x=(New-Object -ComObject WScript.Shell).CreateShortcut($env:BC_LINK);"
         "@{Target=$x.TargetPath;Args=$x.Arguments;Working=$x.WorkingDirectory}|ConvertTo-Json -Compress")
    result=json.loads(subprocess.check_output([str(powershell),"-NoProfile","-NonInteractive","-STA","-Command",cmd],
                                              env=env,timeout=45).decode("utf-8-sig"))
    plain(link)
    need(Path(result["Target"]).resolve()==binary and result["Args"]=="serve"
         and Path(result["Working"]).resolve()==work,"shell shortcut target/args mismatch")
    return sha(link)


class SHELLEXECUTEINFO(ctypes.Structure):
    _fields_=[("cbSize",W.DWORD),("fMask",ctypes.c_ulong),("hwnd",W.HWND),
              ("lpVerb",W.LPCWSTR),("lpFile",W.LPCWSTR),("lpParameters",W.LPCWSTR),
              ("lpDirectory",W.LPCWSTR),("nShow",ctypes.c_int),("hInstApp",W.HINSTANCE),
              ("lpIDList",ctypes.c_void_p),("lpClass",W.LPCWSTR),("hkeyClass",W.HKEY),
              ("dwHotKey",W.DWORD),("hIconOrMonitor",W.HANDLE),("hProcess",W.HANDLE)]


class OwnedShortcut:
    """Shell-open the actual .lnk. Stop only the independently identified returned process handle."""
    def __init__(self,link,link_sha,binary,binary_sha,work,expected_sid):
        self.link,self.link_sha,self.binary,self.binary_sha,self.work=link,link_sha,binary,binary_sha,work
        self.expected_sid=expected_sid
        self.handle=None
        self.owned=False
        self.k=ctypes.WinDLL("kernel32",use_last_error=True)
        self.s=ctypes.WinDLL("shell32",use_last_error=True)
        self.adv=ctypes.WinDLL("advapi32",use_last_error=True)
        self.adv.OpenProcessToken.argtypes=[W.HANDLE,W.DWORD,ctypes.POINTER(W.HANDLE)]
        self.adv.OpenProcessToken.restype=W.BOOL
        self.adv.GetTokenInformation.argtypes=[W.HANDLE,W.DWORD,ctypes.c_void_p,W.DWORD,ctypes.POINTER(W.DWORD)]
        self.adv.GetTokenInformation.restype=W.BOOL
        self.adv.ConvertSidToStringSidW.argtypes=[ctypes.c_void_p,ctypes.POINTER(W.LPWSTR)]
        self.adv.ConvertSidToStringSidW.restype=W.BOOL
        self.k.LocalFree.argtypes=[W.HANDLE];self.k.LocalFree.restype=W.HANDLE
        self.s.ShellExecuteExW.argtypes=[ctypes.POINTER(SHELLEXECUTEINFO)]
        self.s.ShellExecuteExW.restype=W.BOOL
        self.k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,ctypes.POINTER(W.DWORD)]
        self.k.QueryFullProcessImageNameW.restype=W.BOOL
        self.k.GetProcessId.argtypes=[W.HANDLE];self.k.GetProcessId.restype=W.DWORD
        self.k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];self.k.WaitForSingleObject.restype=W.DWORD
        self.k.TerminateProcess.argtypes=[W.HANDLE,W.UINT];self.k.TerminateProcess.restype=W.BOOL
        self.k.GetExitCodeProcess.argtypes=[W.HANDLE,ctypes.POINTER(W.DWORD)];self.k.GetExitCodeProcess.restype=W.BOOL
        self.k.CloseHandle.argtypes=[W.HANDLE];self.k.CloseHandle.restype=W.BOOL

    def verify_user(self):
        token=W.HANDLE()
        need(self.adv.OpenProcessToken(self.handle,8,ctypes.byref(token)),"cannot verify shell process user")
        try:
            size=W.DWORD()
            self.adv.GetTokenInformation(token,1,None,0,ctypes.byref(size))
            need(0<size.value<=8192,"invalid process user metadata size")
            data=ctypes.create_string_buffer(size.value)
            need(self.adv.GetTokenInformation(token,1,data,size.value,ctypes.byref(size)),"process user unavailable")
            sid=ctypes.cast(data,ctypes.POINTER(ctypes.c_void_p)).contents.value
            string=W.LPWSTR()
            need(self.adv.ConvertSidToStringSidW(sid,ctypes.byref(string)),"process SID unavailable")
            try:
                need(string.value==self.expected_sid,"shell process user differs from standard user")
            finally:self.k.LocalFree(ctypes.cast(string,W.HANDLE))
        finally:self.k.CloseHandle(token)

    def __enter__(self):
        need(sha(self.link)==self.link_sha and sha(self.binary)==self.binary_sha,"changed launch fixture")
        info=SHELLEXECUTEINFO();info.cbSize=ctypes.sizeof(info)
        info.fMask=0x40|0x100   # NOCLOSEPROCESS | NOASYNC, no security/UI suppression.
        info.lpVerb="open";info.lpFile=str(self.link);info.lpDirectory=str(self.work);info.nShow=1
        need(self.s.ShellExecuteExW(ctypes.byref(info)) and info.hProcess,"shell launch blocked or returned no process")
        self.handle=info.hProcess
        try:
            image=ctypes.create_unicode_buffer(32768);size=W.DWORD(len(image))
            need(self.k.QueryFullProcessImageNameW(self.handle,0,image,ctypes.byref(size)),"cannot verify shell process image")
            path=Path(image.value).resolve()
            need(path==self.binary and sha(path)==self.binary_sha,"unexpected shell process identity")
            self.verify_user()
            self.owned=True
        except Exception:
            self.close()
            raise
        return self

    def wait(self,ms):
        need(self.owned and self.handle,"unverified process")
        result=self.k.WaitForSingleObject(self.handle,ms)
        need(result in (0,258),"process wait failed")
        return result==0

    def code(self):
        code=W.DWORD()
        need(self.owned and self.k.GetExitCodeProcess(self.handle,ctypes.byref(code)),"exit code unavailable")
        return code.value

    def listen(self,url,port):
        deadline=time.monotonic()+45
        while time.monotonic()<deadline:
            need(not self.wait(0),"ordinary shortcut exited before listening")
            try:
                record=api(url,"/api/runtime",1)
            except (OSError,ValueError,urllib.error.URLError):
                time.sleep(.15)
                continue
            need(listener_pids(port)=={self.k.GetProcessId(self.handle)},"runtime listener not exact shell process")
            expected={"kind":"official-llama.cpp","tag":"b13799","backend":"cpu","bundle_verified":True,"gpu_device_enumerated":False}
            need(record.get("runtime")=="burncloud-node" and record.get("engine")==expected,"unexpected runtime identity")
            return record
        raise ValueError("ordinary shortcut endpoint not reached")

    def close(self):
        if self.handle:
            if self.owned and not self.wait(0):
                need(self.k.TerminateProcess(self.handle,1),"owned process stop failed")
                need(self.wait(10000),"owned process still running")
            self.k.CloseHandle(self.handle);self.handle=None;self.owned=False

    def __exit__(self,*_):
        self.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("binary","runtime-manifest","archive-dir","chat","browser","work","report"):
        parser.add_argument("--"+key,type=Path,required=True)
    for key in ("source-sha","run-id","binary-sha","expected-sid"):
        parser.add_argument("--"+key,required=True)
    a=parser.parse_args()
    need(sys.platform=="win32" and not ctypes.windll.shell32.IsUserAnAdmin(),"disposable Windows standard user required")
    row=list(csv.reader(subprocess.check_output(["whoami","/user","/fo","csv","/nh"],text=True).splitlines()))
    need(len(row)==1 and row[0][-1]==a.expected_sid,"wrong user SID")
    for path in (a.binary,a.runtime_manifest,a.chat,a.browser,a.archive_dir/ARCHIVE):plain(path)
    need(sha(a.binary)==a.binary_sha and sha(a.chat)==CHAT_SHA and sha(a.archive_dir/ARCHIVE)==ARCHIVE_SHA,"input pin mismatch")
    manifest=json.loads(a.runtime_manifest.read_text(encoding="utf-8"))
    need(manifest["source_sha"]==a.source_sha and str(manifest["ci_run_id"])==a.run_id and manifest["binary_sha256"]==a.binary_sha,"candidate identity mismatch")
    files={"burncloud.exe","README.txt","THIRD-PARTY-NOTICES.txt","WINDOWS-THIRD-PARTY-NOTICES.txt"}
    need(set(manifest["files"])==files and {p.name for p in a.binary.parent.iterdir()}==files|{"runtime-manifest.json","SHA256SUMS"},"wrong runtime-only file set")
    for name,record in manifest["files"].items():
        path=a.binary.parent/name;plain(path)
        need(path.stat().st_size==record["size"] and sha(path)==record["sha256"],"runtime entry mismatch")
    sums=a.binary.parent/"SHA256SUMS";plain(sums);seen=set()
    for line in sums.read_text(encoding="ascii").splitlines():
        digest,name=line.split(maxsplit=1);name=name.lstrip("*")
        need(name in files|{"runtime-manifest.json"} and name not in seen and sha(a.binary.parent/name)==digest,"runtime sums mismatch")
        seen.add(name)
    need(seen==files|{"runtime-manifest.json"},"missing runtime sums")
    a.binary=a.binary.resolve();a.work=a.work.resolve();plain(a.work,True)
    need(not a.report.exists(),"report exists")
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\"+a.expected_sid,0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY) as key:
        profile=Path(os.path.expandvars(winreg.QueryValueEx(key,"ProfileImagePath")[0]))
    for name,path in [("USERPROFILE",profile),("HOME",profile),("LOCALAPPDATA",profile/"AppData/Local"),("APPDATA",profile/"AppData/Roaming")]:
        if name!="HOME":need(not os.environ.get(name) or Path(os.environ[name])==path,"foreign profile environment")
        plain(path,True);os.environ[name]=str(path)
    bundle=profile/".burncloud/engines/b13799/windows-x86_64-cpu"
    selection=profile/".burncloud/engine-startup"
    need(not bundle.exists() and not selection.exists(),"fresh engine and preference required")
    link=Path(os.environ["APPDATA"])/"Microsoft/Windows/Start Menu/Programs"/("BurnCloud Node Next Start Pilot "+a.binary_sha[:12]+".lnk")
    for key in list(os.environ):
        if key.lower().startswith(("burncloud_","olama_","ollama_")):del os.environ[key]
    port=local_port();url=f"http://127.0.0.1:{port}"
    os.environ.update(BURNCLOUD_HOST=f"127.0.0.1:{port}",BURNCLOUD_P2P="off",BURNCLOUD_REGISTRY="off",
                      BURNCLOUD_MODELS=str(a.work/"models"),TOKIO_WORKER_THREADS="2",BURNCLOUD_NUM_THREAD="1")
    result=subprocess.run([str(a.binary),"engine","install","--backend","cpu","--archive-dir",str(a.archive_dir)],
                          cwd=a.work,capture_output=True,text=True,timeout=90,check=True)
    need(json.loads(result.stdout)["verified"] is True and sha(bundle/"llama-server.exe")==ENGINE_SHA,"offline fixture failed")
    link_sha=make_link(link,a.binary,a.work);captures=[]
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=str(a.browser),headless=True,args=["--disable-dev-shm-usage"])
            try:
                ctx=browser.new_context(viewport={"width":1280,"height":800},locale="en-US")
                external=[];errors=[]
                def route(rt):
                    if rt.request.url.startswith(url+"/"):rt.continue_()
                    else:external.append(rt.request.url);rt.abort()
                ctx.route("**/*",route)
                def page_for():
                    page=ctx.new_page();page.on("pageerror",lambda e:errors.append(str(e)))
                    page.goto(url+"/ui",wait_until="networkidle")
                    if page.locator("html").get_attribute("lang")!="en":page.locator("#lang").click()
                    return page
                def capture(page,name):
                    path=a.work/name;page.screenshot(path=str(path),animations="disabled")
                    captures.append({"name":name,"sha256":sha(path)})
                def launcher():
                    need(not listener_pids(port),"fixture port already has a listener")
                    return OwnedShortcut(link,link_sha,a.binary,a.binary_sha,a.work,a.expected_sid)
                with launcher() as proc:
                    proc.listen(url,port)
                    page=page_for();page.locator("#manage").click()
                    choose=page.locator('[data-engine-backend="cpu"] [data-engine-startup="cpu"]')
                    expect(choose).to_be_visible(timeout=15000)
                    page.once("dialog",lambda d:d.accept())
                    with page.expect_response(lambda r:r.url==url+"/api/engine/startup-select") as reply:choose.click()
                    need(reply.value.status==200 and reply.value.json()["saved"] is True,"actual GUI selection refused")
                    need(api(url,"/api/recommendations")["official_engine_plan"]["startup_backend"]=="cpu","preference not observed")
                    need(api(url,"/api/runtime")["engine"]["backend"]=="cpu","current engine changed")
                    capture(page,"next-start-choice.png");page.close()
                stash=bundle.with_name("cpu-test-held");need(not stash.exists(),"fixture collision")
                bundle.rename(stash)
                try:
                    with launcher() as proc:
                        need(proc.wait(20000) and proc.code()!=0,"missing selected engine silently started")
                        need(not listener_pids(port),"unexpected listener after refused start")
                finally:stash.rename(bundle)
                with launcher() as proc:
                    receipt=proc.listen(url,port)
                    page=page_for()
                    page.locator("#openImport").click();page.locator("#importFile").set_input_files(str(a.chat))
                    page.locator("#importName").fill("setup-pilot-chat");page.locator("#importSha").fill(CHAT_SHA)
                    page.locator("#warmAfterImport").check();page.locator("#startImport").click()
                    expect(page.locator("#importDialog")).to_be_hidden(timeout=90000)
                    expect(page.locator("#model")).to_have_value("setup-pilot-chat:latest",timeout=90000)
                    page.locator("#tune").click();page.locator("#temperature").fill("0");page.locator("#num_predict").fill("12")
                    page.locator("#settings button.primary").click()
                    page.locator("#prompt").fill("What is the capital of France?");page.locator("#send").click()
                    expect(page.locator("#thread .answer .tools")).to_be_visible(timeout=90000)
                    body=page.locator("#thread .answer").last.locator(":scope > div:not(.head):not(.tools)")
                    expect(body).to_be_visible(timeout=10000)
                    need(bool(body.inner_text().strip()),"first answer body not visibly rendered")
                    need(page.locator("#alert").is_hidden(),"actual chat error")
                    history=page.evaluate("JSON.parse(localStorage.getItem('burncloud.node.history'))")
                    answer=history[0]["messages"][-1]
                    need(answer["role"]=="assistant" and bool(answer["content"].strip()),"empty first answer")
                    capture(page,"next-start-first-answer.png");page.close()
                need(not listener_pids(port) and not external and not errors,"fixture listener or browser errors")
            finally:browser.close()
        a.report.write_text(json.dumps({"result":"packed-runtime-actual-shell-next-start-pass","scope":"unsigned portable runtime, offline official CPU archive fixture; P2P separately; no signed Setup/GPU/WAN/release",
            "source_sha":a.source_sha,"ci_run_id":a.run_id,"binary_sha256":a.binary_sha,"actual_ordinary_user_sid":a.expected_sid,
            "link_sha256":link_sha,"actual_shell_execution":True,"real_gui_selection":True,"missing_selected_refused":True,
            "actual_first_answer_nonempty":True,"runtime":receipt,"captures":captures},indent=2)+"\n",encoding="utf-8")
    finally:
        if link.exists() and sha(link)==link_sha:link.unlink()


if __name__=="__main__":
    main()
