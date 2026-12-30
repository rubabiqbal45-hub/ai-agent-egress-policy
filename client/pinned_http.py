import http.client
import socket
import urllib.request
from urllib.parse import urlparse, urljoin

REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, pinned_ip, timeout=5):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, pinned_ip, context=None, timeout=5):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def naive_fetch(url, timeout=5):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as resp:
            body = resp.read(65536).decode("utf-8", errors="replace")
            return {"ok": True, "status": getattr(resp, "status", 200), "body": body, "final_url": resp.geturl(), "error": None}
    except Exception as e:
        return {"ok": False, "status": None, "body": "", "final_url": url, "error": str(e)}


def pinned_get(scheme, hostname, port, pinned_ip, path, timeout=5, context=None):
    if scheme == "https":
        conn = PinnedHTTPSConnection(hostname, port, pinned_ip, context=context, timeout=timeout)
    else:
        conn = PinnedHTTPConnection(hostname, port, pinned_ip, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "ai-agent-egress-policy/1.0"})
        resp = conn.getresponse()
        body = resp.read(65536).decode("utf-8", errors="replace")
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, body
    finally:
        conn.close()


def safe_fetch(url, policy, max_redirects=3, timeout=5):
    current = url
    hops = []
    for hop in range(max_redirects + 1):
        d = policy.evaluate_url(current, hop=hop)
        hops.append(d)
        if d["decision"] == "DENY":
            return {"ok": False, "blocked": True, "reason": d["reason"], "hops": hops, "final_url": current, "status": None, "body": "", "pinned_ip": d.get("resolved_ip")}
        parsed = urlparse(current)
        path = parsed.path or "/"
        if parsed.query:
            path = path + "?" + parsed.query
        try:
            status, headers, body = pinned_get(d["scheme"], d["hostname"], d["port"], d["resolved_ip"], path, timeout=timeout)
        except Exception as e:
            return {"ok": False, "blocked": True, "reason": "connect_failed_pinned_ip:" + str(e), "hops": hops, "final_url": current, "status": None, "body": "", "pinned_ip": d["resolved_ip"]}
        if status in REDIRECT_STATUSES and "location" in headers:
            if hop == max_redirects:
                return {"ok": False, "blocked": True, "reason": "too_many_redirects", "hops": hops, "final_url": current, "status": status, "body": body, "pinned_ip": d["resolved_ip"]}
            current = urljoin(current, headers["location"])
            continue
        return {"ok": True, "blocked": False, "reason": "allowed", "status": status, "body": body, "hops": hops, "final_url": current, "pinned_ip": d["resolved_ip"]}
    return {"ok": False, "blocked": True, "reason": "redirect_loop", "hops": hops, "final_url": current}
