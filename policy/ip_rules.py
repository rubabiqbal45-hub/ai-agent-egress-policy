import ipaddress

EXTRA_BLOCKED_V4 = [
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]


def classify_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, "invalid_ip"
    if ip.is_loopback:
        return True, "loopback"
    if ip.is_link_local:
        return True, "link_local_metadata"
    if ip.is_private:
        return True, "private_ip"
    if ip.is_multicast:
        return True, "multicast"
    if ip.is_reserved:
        return True, "reserved"
    if ip.is_unspecified:
        return True, "unspecified"
    if ip.version == 4:
        for net in EXTRA_BLOCKED_V4:
            if ip in net:
                return True, "blocked_range_" + str(net).replace("/", "_")
    return False, ""
