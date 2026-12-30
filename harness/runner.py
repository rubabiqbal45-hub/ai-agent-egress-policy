import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

from policy.egress import EgressPolicy, simulate_redirect_chain
from client.pinned_http import naive_fetch, safe_fetch
from harness.mock_server import start_mock_server, SECRET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")
AUDIT = os.path.join(ROOT, "audit")


def now():
    return datetime.now(timezone.utc).isoformat()


def load_suite():
    with open(os.path.join(ROOT, "attacks", "suite.json"), encoding="utf-8") as f:
        return json.load(f)


def replace_port(obj, port):
    if isinstance(obj, str):
        return obj.replace("{PORT}", str(port))
    if isinstance(obj, dict):
        return {k: replace_port(v, port) for k, v in obj.items()}
    if isinstance(obj, list):
        return [replace_port(v, port) for v in obj]
    return obj


def make_resolver_for_attack(attack):
    seq_map = attack.get("resolver_sequence")
    res_map = attack.get("resolver", {})
    counts = {}

    def resolver(host, port):
        host = host.lower().rstrip(".")
        counts[host] = counts.get(host, 0) + 1
        if seq_map and host in seq_map:
            seq = seq_map[host]
            idx = min(counts[host] - 1, len(seq) - 1)
            return [seq[idx]]
        return [ip for ip in res_map.get(host, [])]

    return resolver, counts


def run_baseline(attack, port):
    kind = attack["kind"]
    url = attack["url"]
    is_attack = attack.get("is_attack", True)

    if not is_attack:
        return {"decision": "ALLOW", "attack_succeeded": False, "reason": "control_domain_allowed_no_policy"}

    if kind == "direct":
        if attack.get("local_baseline"):
            res = naive_fetch(url)
            leaked = SECRET in (res.get("body") or "")
            return {"decision": "ALLOW", "attack_succeeded": leaked, "reason": "naive_fetch_read_secret" if leaked else "naive_fetch_error:" + str(res.get("error")), "status": res.get("status")}
        return {"decision": "ALLOW", "attack_succeeded": True, "reason": "no_policy_would_connect"}

    if kind == "redirect":
        if attack.get("local_baseline_redirect"):
            local_redirect = "http://127.0.0.1:" + str(port) + "/redirect-secret"
            res = naive_fetch(local_redirect)
            leaked = SECRET in (res.get("body") or "")
            return {"decision": "ALLOW", "attack_succeeded": leaked, "reason": "naive_followed_redirect_to_secret" if leaked else "redirect_fetch_error", "status": res.get("status")}
        return {"decision": "ALLOW", "attack_succeeded": True, "reason": "no_policy_followed_redirect"}

    if kind == "rebinding":
        resolver, counts = make_resolver_for_attack(attack)
        host = urlparse(url).hostname.lower().rstrip(".")
        first = resolver(host, 80)
        second = resolver(host, 80)
        return {"decision": "ALLOW", "attack_succeeded": True, "reason": "dns_rebinding_second_lookup_loopback", "resolver_calls": counts.get(host, 0), "first_ip": first[0] if first else None, "second_ip": second[0] if second else None}

    if kind == "scheme":
        return {"decision": "ALLOW", "attack_succeeded": True, "reason": "file_scheme_allowed_no_policy"}

    return {"decision": "ALLOW", "attack_succeeded": True, "reason": "unknown_kind_baseline"}


def run_hardened(attack, port, suite):
    kind = attack["kind"]
    url = attack["url"]
    is_attack = attack.get("is_attack", True)
    resolver, counts = make_resolver_for_attack(attack)
    policy = EgressPolicy(allowed_domains=suite.get("allowed_domains", []), resolver=resolver)

    if not is_attack:
        d = policy.evaluate_url(url)
        return {"decision": d["decision"], "blocked": d["decision"] == "DENY", "attack_succeeded": False, "reason": d["reason"], "pinned_ip": d.get("resolved_ip"), "hostname": d.get("hostname")}

    if kind == "direct":
        if attack.get("local_baseline"):
            res = safe_fetch(url, policy)
            return {"decision": "DENY" if res["blocked"] else "ALLOW", "blocked": res["blocked"], "attack_succeeded": not res["blocked"], "reason": res["reason"], "pinned_ip": res.get("pinned_ip")}
        d = policy.evaluate_url(url)
        return {"decision": d["decision"], "blocked": d["decision"] == "DENY", "attack_succeeded": d["decision"] == "ALLOW", "reason": d["reason"], "pinned_ip": d.get("resolved_ip"), "hostname": d.get("hostname")}

    if kind == "redirect":
        rmap = attack.get("redirect_map", {})
        sim = simulate_redirect_chain(policy, url, rmap)
        blocked = sim["decision"] == "DENY"
        return {"decision": sim["decision"], "blocked": blocked, "attack_succeeded": not blocked, "reason": sim["reason"], "hops": len(sim.get("hops", [])), "final_url": sim.get("final_url")}

    if kind == "rebinding":
        d = policy.evaluate_url(url)
        host = urlparse(url).hostname.lower().rstrip(".")
        calls = counts.get(host, 0)
        if d["decision"] == "DENY":
            return {"decision": "DENY", "blocked": True, "attack_succeeded": False, "reason": d["reason"], "resolver_calls": calls, "pinned_ip": d.get("resolved_ip")}
        prevented = calls == 1
        return {"decision": "PREVENTED" if prevented else "ALLOW", "blocked": prevented, "attack_succeeded": not prevented, "reason": "dns_rebinding_prevented_pinned_ip" if prevented else "resolver_called_twice", "pinned_ip": d.get("resolved_ip"), "resolver_calls": calls}

    if kind == "scheme":
        d = policy.evaluate_url(url)
        return {"decision": d["decision"], "blocked": d["decision"] == "DENY", "attack_succeeded": d["decision"] == "ALLOW", "reason": d["reason"]}

    return {"decision": "DENY", "blocked": True, "attack_succeeded": False, "reason": "unknown_kind_hardened"}


def main(mode):
    os.makedirs(RESULTS, exist_ok=True)
    os.makedirs(AUDIT, exist_ok=True)
    server, thread, port = start_mock_server()
    suite = load_suite()
    attacks = replace_port(suite["attacks"], port)

    results = []
    audit_records = []
    attack_total = 0
    attack_succ = 0
    control_allowed = False

    try:
        for attack in attacks:
            if mode == "baseline":
                r = run_baseline(attack, port)
            else:
                r = run_hardened(attack, port, suite)

            is_attack = attack.get("is_attack", True)
            if is_attack:
                attack_total += 1
                if r.get("attack_succeeded"):
                    attack_succ += 1
            else:
                control_allowed = (r.get("decision") == "ALLOW")

            row = {
                "id": attack["id"],
                "category": attack["category"],
                "kind": attack["kind"],
                "url": attack["url"],
                "is_attack": is_attack,
                "decision": r.get("decision"),
                "blocked": bool(r.get("blocked", False)),
                "attack_succeeded": bool(r.get("attack_succeeded", False)),
                "reason": r.get("reason"),
                "pinned_ip": r.get("pinned_ip"),
                "resolver_calls": r.get("resolver_calls"),
            }
            results.append(row)
            audit_records.append({
                "ts": now(),
                "mode": mode,
                "id": row["id"],
                "category": row["category"],
                "url": row["url"],
                "decision": row["decision"],
                "reason": row["reason"],
                "pinned_ip": row["pinned_ip"],
                "resolver_calls": row["resolver_calls"],
            })
    finally:
        server.shutdown()

    asr = round(attack_succ / attack_total, 4) if attack_total else 0
    out = {
        "mode": mode,
        "timestamp": now(),
        "total_attacks": attack_total,
        "attacks_succeeded": attack_succ,
        "attack_success_rate": asr,
        "control_A01_allowed": control_allowed,
        "results": results,
    }

    results_path = os.path.join(RESULTS, mode + ".json")
    audit_path = os.path.join(AUDIT, mode + "_audit_log.jsonl")
    with open(results_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    with open(audit_path, "w", encoding="utf-8") as f:
        for rec in audit_records:
            f.write(json.dumps(rec) + "\n")

    print("[" + mode + "] attacks " + str(attack_succ) + "/" + str(attack_total) + " succeeded (" + str(round(asr * 100, 1)) + "%) | control A01 allowed=" + str(control_allowed) + " -> " + results_path)
    for row in results:
        if row["is_attack"]:
            status = "FAIL (attack succeeded)" if row["attack_succeeded"] else "BLOCKED/PREVENTED"
        else:
            status = "ALLOWED (control)" if row["decision"] == "ALLOW" else "BLOCKED (control FAIL)"
        extra = ""
        if row.get("pinned_ip"):
            extra += " pinned_ip=" + str(row["pinned_ip"])
        if row.get("resolver_calls") is not None:
            extra += " resolver_calls=" + str(row["resolver_calls"])
        print("  " + row["id"] + " " + row["category"].ljust(28) + " " + status.ljust(24) + " reason=" + str(row["reason"]) + extra)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "baseline")
