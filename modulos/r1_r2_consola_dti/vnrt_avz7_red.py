"""Lab6 topology D baseline and session permissions using the primary tree."""
import argparse
import time

from vnrt_flujos_https_paso3 import ADJ, C, DPID, HOSTS, api, path, stored_names

P = "g2-d-"
SPEC = {"lms": ("h5", 443), "notas": ("h4", 443), "administracion": ("h4", 8443)}
CLIENTS = {HOSTS[name][3]: name for name in C["clients"]}

def flow(switch, name, priority, actions="", **match):
    return dict(
        switch=DPID[switch], name=P+name, table="0", priority=str(priority),
        active="true", idle_timeout="0", hard_timeout="0", actions=actions,
        **{key: str(value) for key, value in match.items()},
    )

def hops(source, destination):
    origin, first, _, _ = HOSTS[source]
    end, last, _, _ = HOSTS[destination]
    route = path(origin, end)
    for index, switch in enumerate(route):
        ingress = first if index == 0 else ADJ[switch][route[index-1]]
        egress = last if index == len(route)-1 else ADJ[switch][route[index+1]]
        yield switch, ingress, egress

def arp(source, destination):
    _, _, mac, address = HOSTS[source]
    target = HOSTS[destination][3]
    rules = []
    for switch, ingress, egress in hops(source, destination):
        actions = "output=" + str(egress)
        if switch == "sw2" and source in C["clients"]:
            actions += ",output=controller"
        rules.append(flow(
            switch, f"arp-{source}-{destination}-{switch}", 300, actions,
            in_port=ingress, eth_type="0x0806", eth_src=mac, arp_spa=address, arp_tpa=target,
        ))
    return rules

def https(source, destination, name, service, returning=False, grant_seconds=None):
    _, _, srcmac, srcip = HOSTS[source]
    _, _, dstmac, dstip = HOSTS[destination]
    rules = []
    for switch, ingress, egress in hops(source, destination):
        rule = flow(
            switch, f"{name}-{switch}", 500 if grant_seconds is not None else 400,
            f"output={egress}", in_port=ingress, eth_type="0x0800",
            eth_src=srcmac, eth_dst=dstmac, ipv4_src=srcip+"/32",
            ipv4_dst=dstip+"/32", ip_proto=6, **{"tcp_src" if returning else "tcp_dst":service},
        )
        if grant_seconds is not None:
            rule["hard_timeout"] = str(grant_seconds)
        rules.append(rule)
    return rules

def baseline():
    rules = [flow(switch, f"default-{switch}", 50) for switch in DPID]
    for switch, ports in ADJ.items():
        for port in ports.values():
            for kind in ("0x88cc", "0x8942"):
                rules.append(flow(switch, f"discovery-{switch}-{port}-{kind}", 64000,
                    "output=controller", in_port=port, eth_type=kind))
    services = {host for host, _ in SPEC.values()} | {"app"}
    for client in C["clients"]:
        for service in sorted(services):
            rules.extend(arp(client, service))
            rules.extend(arp(service, client))
        rules.extend(https(client, "app", f"portal-{client}-ida", 443))
        rules.extend(https("app", client, f"portal-{client}-retorno", 443, returning=True))
    return rules

def permissions(client, code, seconds, session_id):
    node, service = SPEC[code]
    prefix = f"grant-{session_id[:16]}-{client}-{code}"
    return https(client, node, prefix+"-ida", service, grant_seconds=seconds) + https(
        node, client, prefix+"-retorno", service, returning=True, grant_seconds=seconds,
    )

def push(f):
    r = api('/wm/staticflowpusher/json', 'POST', f)
    if 'pushed' not in str(r).lower():
        raise RuntimeError('Controller rejected flow')

def remove(names):
    for name in names:
        api('/wm/staticflowpusher/json', 'DELETE', {'name': name})

def all_actual():
    result = {}
    for sw, dpid in DPID.items():
        raw = api('/wm/core/switch/' + dpid + '/flow/json')
        rows = []

        def visit(value):
            if isinstance(value, dict):
                if 'match' in value and 'priority' in value:
                    rows.append(value)
                else:
                    for item in value.values():
                        visit(item)
            elif isinstance(value, list):
                for item in value:
                    visit(item)
        visit(raw)
        result[dpid] = rows
    return result

def normal(key, value):
    if isinstance(value, dict):
        value = value.get('portNumber', value.get('value', value))
    text = str(value).lower()
    while text.startswith('0x0x'):
        text = text[2:]
    if key in ('eth_type', 'ip_proto', 'tcp_src', 'tcp_dst', 'udp_src', 'udp_dst', 'in_port'):
        try:
            return int(text, 16) if text.startswith('0x') else int(text)
        except ValueError:
            return text
    if key.startswith('ipv4_'):
        import ipaddress
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            return text
    return text

def actual_contains(f, rows):
    keys = ('in_port', 'eth_src', 'eth_dst', 'eth_type', 'ip_proto', 'ipv4_src', 'ipv4_dst', 'tcp_src', 'tcp_dst', 'udp_src', 'udp_dst', 'arp_spa', 'arp_tpa')
    for r in rows:
        if normal('in_port', r['priority']) != int(f['priority']):
            continue
        if normal('in_port', r.get('tableId', r.get('table_id', 0))) != 0:
            continue
        match = r['match']
        if set(match) != {k for k in keys if k in f}:
            continue
        if all((k in match and normal(k, match[k]) == normal(k, f[k]) for k in keys if k in f)):
            actual = r.get('instructions', {}).get('instruction_apply_actions', {}).get('actions', '')
            if sorted(str(actual).lower().split(',')) != sorted(f['actions'].lower().split(',')) and (not (not f['actions'] and (not actual))):
                continue
            timeout = normal('in_port', r.get('hardTimeoutSec', 0))
            if f['name'].startswith(P + 'grant-') and (not (isinstance(timeout, int) and 0 < timeout <= 30)):
                continue
            return True
    return False

def verify_actual(wanted, timeout=4):
    until = time.monotonic() + timeout
    while True:
        observed = all_actual()
        missing = [f['name'] for f in wanted if not actual_contains(f, observed[f['switch']])]
        if not missing:
            return observed
        if time.monotonic() > until:
            raise RuntimeError('Actual OVS rules missing: ' + ','.join(missing[:6]))
        time.sleep(0.2)


def bootstrap():
    until = time.monotonic() + 40
    expected = set(DPID.values())
    while True:
        try:
            if {row["switchDPID"] for row in api("/wm/core/controller/switches/json")} == expected:
                break
        except OSError:
            pass
        if time.monotonic() >= until:
            raise RuntimeError("Lab6 switches or REST unavailable")
        time.sleep(1)
    wanted = baseline()
    present = stored_names()
    missing = [rule for rule in wanted if rule["name"] not in present]
    for rule in missing:
        push(rule)
    try:
        verify_actual(wanted, timeout=5)
    except RuntimeError:
        for rule in wanted:
            push(rule)
        verify_actual(wanted, timeout=10)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["bootstrap", "verify"])
    if parser.parse_args().action == "bootstrap":
        bootstrap()
    else:
        verify_actual(baseline())
    print("LAB6_BASELINE_VERIFIED", len(baseline()))
