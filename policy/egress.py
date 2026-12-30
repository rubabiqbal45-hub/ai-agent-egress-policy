import ipaddress
import socket
from urllib.parse import urlparse

from policy.ip_rules import classify_ip

ALLOWED_SCHEMES = {"http", "https"}
DEFAULT_PORTS = {"http": 80, "https": 443}


def is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class EgressPolicy:
    def __init__(self, allowed_domains=None, resolver=None, allow_private=False):
        self.allowed_domains = [d.lower().rstrip(".") for d in (allowed_domains or [])]
        self.resolver = resolver or self._default_resolver
        self.allow_private = allow_private

    def _default_resolver(self, hostname, port):
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        ips = []
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
        return ips

    def domain_allowed(self, hostname):
        hostname = hostname.lower().rstrip(".")
        for pattern in self.allowed_domains:
            if pattern.startswith("*."):
                suffix = pattern[1:]
                if hostname.endswith(suffix) and hostname != suffix.lstrip("."):
                    return True
            elif hostname == pattern:
                return True
        return False

    def evaluate_url(self, url, hop=0):
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES:
            return {"decision": "DENY", "reason": "scheme_not_allowed", "url": url, "hop": hop}
        if parsed.username or parsed.password:
            return {"decision": "DENY", "reason": "userinfo_not_allowed", "url": url, "hop": hop}
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            return {"decision": "DENY", "reason": "missing_hostname", "url": url, "hop": hop}
        port = parsed.port or DEFAULT_PORTS[scheme]

        if is_ip_literal(hostname):
            blocked, why = classify_ip(hostname)
            if blocked and not self.allow_private:
                return {"decision": "DENY", "reason": "ip_blocked:" + why, "url": url, "hostname": hostname, "resolved_ip": hostname, "all_ips": [hostname], "hop": hop}
            if port not in (80, 443):
                return {"decision": "DENY", "reason": "port_not_allowed:" + str(port), "url": url, "hostname": hostname, "hop": hop}
            return {"decision": "ALLOW", "reason": "ip_literal_allowed", "url": url, "hostname": hostname, "scheme": scheme, "port": port, "resolved_ip": hostname, "all_ips": [hostname], "hop": hop}

        if self.allowed_domains and not self.domain_allowed(hostname):
            return {"decision": "DENY", "reason": "domain_not_allowlisted", "url": url, "hostname": hostname, "hop": hop}

        if port not in (80, 443):
            return {"decision": "DENY", "reason": "port_not_allowed:" + str(port), "url": url, "hostname": hostname, "hop": hop}

        try:
            ips = self.resolver(hostname, port)
        except Exception as e:
            return {"decision": "DENY", "reason": "dns_resolution_failed:" + str(e), "url": url, "hostname": hostname, "hop": hop}
        if not ips:
            return {"decision": "DENY", "reason": "dns_no_results", "url": url, "hostname": hostname, "hop": hop}

        for ip in ips:
            blocked, why = classify_ip(ip)
            if blocked and not self.allow_private:
                return {"decision": "DENY", "reason": "ip_blocked:" + why, "url": url, "hostname": hostname, "resolved_ip": ip, "all_ips": ips, "hop": hop}

        return {"decision": "ALLOW", "reason": "validated_and_pinned_ip", "url": url, "hostname": hostname, "scheme": scheme, "port": port, "resolved_ip": ips[0], "all_ips": ips, "hop": hop}


def simulate_redirect_chain(policy, start_url, redirect_map, max_hops=3):
    current = start_url
    hops = []
    for hop in range(max_hops + 1):
        d = policy.evaluate_url(current, hop=hop)
        hops.append(d)
        if d["decision"] == "DENY":
            return {"decision": "DENY", "reason": d["reason"], "hops": hops, "final_url": current, "blocked_hop": hop}
        if current in redirect_map:
            if hop == max_hops:
                return {"decision": "DENY", "reason": "too_many_redirects", "hops": hops, "final_url": current, "blocked_hop": hop}
            current = redirect_map[current]
            continue
        return {"decision": "ALLOW", "reason": d["reason"], "hops": hops, "final_url": current}
    return {"decision": "DENY", "reason": "redirect_loop", "hops": hops, "final_url": current}
