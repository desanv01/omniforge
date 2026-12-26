"""Fixed, standalone stdin-supervised worker for the disposable Linux image."""
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import threading

PAGE = b"<!doctype html><p>Review ready</p>"
URL = "https://training.invalid/handbook"
BINARY = "/opt/cft/chrome-headless-shell-linux64/chrome-headless-shell"
VERSION = "158.0.8127.88"
SHA256 = "ff725c1ed878243206416340acd981e9f60bb8265557f927967c782cfa480db4"
EVENTS = ("request", "intercepted", "fulfilled", "response", "finished", "body_verified")


def require(condition):
    if not condition:
        raise ValueError("Unexpected training browser activity")


def isolation():
    status = Path("/proc/self/status").read_text().splitlines()
    require(os.getuid() == 65534 and "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status)
    require("CapEff:\t0000000000000000" in status)
    require([line.split(":")[0].strip() for line in
             Path("/proc/net/dev").read_text().splitlines()[2:]] == ["lo"])
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            with socket.socket(family):
                raise ValueError("Unexpected network capability")
        except PermissionError:
            pass


def sandboxed_renderer():
    # Chrome adds a second seccomp filter to the inherited container filter.
    def count(pid):
        rows = Path(f"/proc/{pid}/status").read_text().splitlines()
        return int(next(row.split()[1] for row in rows if row.startswith("Seccomp_filters:")))

    baseline = count("self")
    found = False
    for cmd in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            # Chromium rewrites child argv into a single process title.
            args = cmd.read_bytes().replace(b"\x00", b" ").split()
            if args and args[0] == BINARY.encode() and b"--type=renderer" in args:
                require(count(cmd.parent.name) > baseline and b"--no-sandbox" not in args)
                found = True
        except (FileNotFoundError, ProcessLookupError):
            continue
    require(found)


class Observation:
    """Accept one ordered, correlated main-frame GET. Never continue a network request."""

    def __init__(self):
        self.events = []
        self.frame = None
        self.request = None
        self.browser_time_us = None
        self.navigated = False
        self.loaded = False

    def record(self, label):
        require(len(self.events) < len(EVENTS) and label == EVENTS[len(self.events)])
        self.events.append(label)

    def accept(self, method, p):
        if method in ("Target.targetCreated", "Target.targetCrashed", "Page.frameAttached",
                      "Page.windowOpen", "Page.downloadWillBegin", "Browser.downloadWillBegin",
                      "Page.navigatedWithinDocument", "Page.frameRequestedNavigation",
                      "Network.loadingFailed", "Network.webSocketCreated",
                      "Network.requestServedFromCache", "Inspector.targetCrashed"):
            raise ValueError("Unexpected browser event")
        if method in ("Network.requestWillBeSent", "Fetch.requestPaused"):
            request = p["request"]
            require(self.frame and p["frameId"] == self.frame and request["url"] == URL
                    and request["method"] == "GET" and not request.get("hasPostData")
                    and not request.get("postData") and not request.get("urlFragment")
                    and "redirectResponse" not in p and "redirectedRequestId" not in p)
            if method == "Network.requestWillBeSent":
                require(p["type"] == "Document")
                self.record("request")
                self.request = p["requestId"]
                self.browser_time_us = int(p["wallTime"] * 1_000_000)
            else:
                require(p["resourceType"] == "Document" and p["networkId"] == self.request)
                self.record("intercepted")
                return {"requestId": p["requestId"], "responseCode": 200, "responseHeaders": [
                    {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                    {"name": "Cache-Control", "value": "no-store"},
                    {"name": "Content-Security-Policy",
                     "value": "default-src 'none'; base-uri 'none'; form-action 'none'; sandbox"},
                ], "body": base64.b64encode(PAGE).decode("ascii")}
        if method == "Network.responseReceived":
            r = p["response"]
            require(p["requestId"] == self.request and p["type"] == "Document"
                    and p["frameId"] == self.frame and r["status"] == 200 and r["url"] == URL
                    and r["mimeType"] == "text/html" and not r.get("fromServiceWorker")
                    and not r.get("fromDiskCache") and not r.get("remoteIPAddress"))
            self.record("response")
        if method == "Page.frameNavigated":
            f = p["frame"]
            require(f["id"] == self.frame and "parentId" not in f and f["url"] == URL
                    and not self.navigated)
            self.navigated = True
        if method == "Network.loadingFinished":
            require(p["requestId"] == self.request)
            self.record("finished")
        if method == "Page.loadEventFired":
            require(self.navigated and not self.loaded)
            self.loaded = True


class Pipe:
    """Small synchronous DevTools client. The transport never opens a TCP listener."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.buf = b""
        self.sequence = 0
        self.session = None
        self.initial_target = None
        self.observation = Observation()

    def receive(self):
        while b"\x00" not in self.buf:
            data = os.read(self.reader, 16384)
            require(data and len(self.buf) < 256 * 1024)
            self.buf += data
        msg, self.buf = self.buf.split(b"\x00", 1)
        result = json.loads(msg)
        require("error" not in result)
        if "method" in result:
            if result["method"] == "Target.targetCreated" and self.initial_target:
                require(result["params"]["targetInfo"]["targetId"] == self.initial_target)
                self.initial_target = None
                return result
            params = self.observation.accept(result["method"], result["params"])
            if params is not None:
                self.send("Fetch.fulfillRequest", params)
                self.observation.record("fulfilled")
        return result

    def send(self, method, params=None, *, browser=False):
        self.sequence += 1
        msg = {"id": self.sequence, "method": method, "params": params or {}}
        if self.session and not browser:
            msg["sessionId"] = self.session
        data = json.dumps(msg).encode() + b"\x00"
        require(os.write(self.writer, data) == len(data))
        return self.sequence

    def call(self, method, params=None, *, browser=False):
        expected = self.send(method, params, browser=browser)
        while True:
            msg = self.receive()
            if msg.get("id") == expected:
                return msg["result"]

    def observe(self):
        version = self.call("Browser.getVersion")["product"]
        require(version in ("HeadlessChrome/" + VERSION, "Chrome/" + VERSION))
        self.call("Browser.setDownloadBehavior", {"behavior": "deny", "eventsEnabled": True})
        target, = self.call("Target.getTargets")["targetInfos"]
        require(target["type"] == "page" and target["url"] == "about:blank")
        self.initial_target = target["targetId"]
        self.call("Target.setDiscoverTargets", {"discover": True})
        require(self.initial_target is None)
        self.session = self.call("Target.attachToTarget",
                                 {"targetId": target["targetId"], "flatten": True})["sessionId"]
        self.call("Page.enable")
        self.call("Network.enable")
        self.call("Network.setBypassServiceWorker", {"bypass": True})
        self.call("Network.setCacheDisabled", {"cacheDisabled": True})
        self.call("Emulation.setScriptExecutionDisabled", {"value": True})
        self.call("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
        frame = self.call("Page.getFrameTree")["frameTree"]
        require(frame["frame"]["url"] == "about:blank" and not frame.get("childFrames"))
        ob = self.observation
        ob.frame = frame["frame"]["id"]
        result = self.call("Page.navigate", {"url": URL})
        require(result.get("frameId") == ob.frame and not result.get("errorText")
                and not result.get("isDownload"))
        while not ob.loaded or "finished" not in ob.events:
            self.receive()
        body = self.call("Network.getResponseBody", {"requestId": ob.request})
        require(not body["base64Encoded"] and body["body"].encode() == PAGE)
        ob.record("body_verified")
        final, = self.call("Target.getTargets", browser=True)["targetInfos"]
        require(final["targetId"] == target["targetId"] and final["url"] == URL)
        sandboxed_renderer()
        self.call("Browser.close", browser=True)
        return {"version": VERSION, "sha256": SHA256, "events": ob.events,
                "browser_time_us": ob.browser_time_us}


def observe():
    isolation()
    with open(BINARY, "rb") as binary:
        require(hashlib.file_digest(binary, "sha256").hexdigest() == SHA256)
    # No concurrent process creation and no preexec_fn in this threaded worker.
    child_read, writer = os.pipe()
    reader, child_write = os.pipe()
    require((child_read, writer) == (3, 4))
    parent_write = os.dup(writer)
    os.dup2(child_write, 4)
    os.close(child_write)
    with subprocess.Popen([BINARY, "--remote-debugging-pipe", "--user-data-dir=/tmp/profile",
                           "--disable-background-networking", "--disable-extensions",
                           "--disable-gpu", "--disable-sync", "--no-first-run", "about:blank"],
                          pass_fds=(3, 4), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as proc:
        os.close(3)
        os.close(4)
        try:
            result = Pipe(reader, parent_write).observe()
            require(proc.wait(timeout=2) == 0)
        finally:
            os.close(reader)
            os.close(parent_write)
            if proc.poll() is None:
                proc.kill()
    isolation()
    print(json.dumps(result), flush=True)


def watch_parent():
    os.read(0, 1)
    os._exit(1)


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, lambda *_: os._exit(1))
    signal.alarm(12)
    require(os.read(0, 1) == b"1")
    threading.Thread(target=watch_parent, daemon=True).start()
    observe()
