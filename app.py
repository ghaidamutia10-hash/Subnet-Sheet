import ipaddress
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)


def to_binary_octets(addr: ipaddress.IPv4Address) -> list[str]:
    return [f"{int(octet):08b}" for octet in addr.packed]


def classify_ip(ip: ipaddress.IPv4Address) -> str:
    if ip.is_loopback:
        return "LOOPBACK"
    if ip.is_private:
        return "PRIVATE (RFC 1918)"
    if ip.is_multicast:
        return "MULTICAST"
    if ip.is_link_local:
        return "LINK-LOCAL"
    if ip.is_reserved:
        return "RESERVED"
    return "PUBLIC"


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    raw_cidr = (data.get("cidr") or "").strip()
    split_prefix_raw = data.get("split_prefix")

    if not raw_cidr:
        return jsonify({"error": "Enter an IPv4 address or CIDR, e.g. 192.168.10.5/24"}), 400

    try:
        iface = ipaddress.IPv4Interface(raw_cidr)
        net = iface.network
    except ValueError:
        return jsonify({"error": "Invalid IPv4/CIDR format. Example: 192.168.10.0/24"}), 400

    # Usable hosts handling for /31 and /32 edge cases
    if net.prefixlen == 32:
        first_host = str(net.network_address)
        last_host = str(net.network_address)
        usable_hosts = 1
    elif net.prefixlen == 31:
        first_host = str(net.network_address)
        last_host = str(net.broadcast_address)
        usable_hosts = 2
    else:
        first_host = str(net.network_address + 1)
        last_host = str(net.broadcast_address - 1)
        usable_hosts = net.num_addresses - 2

    # Optional subnet splitting
    subnets_data = []
    split_error = None
    if split_prefix_raw not in (None, ""):
        try:
            new_prefix = int(split_prefix_raw)
            if new_prefix <= net.prefixlen or new_prefix > 32:
                split_error = f"Target prefix must be between /{net.prefixlen + 1} and /32."
            else:
                total_subnets = 2 ** (new_prefix - net.prefixlen)
                if total_subnets > 64:
                    split_error = f"Too many subnets to preview ({total_subnets}). Max preview is 64 blocks."
                else:
                    for idx, sub in enumerate(net.subnets(new_prefix=new_prefix), start=1):
                        if sub.prefixlen == 32:
                            u_range = str(sub.network_address)
                            u_count = 1
                        elif sub.prefixlen == 31:
                            u_range = f"{sub.network_address} – {sub.broadcast_address}"
                            u_count = 2
                        else:
                            u_range = f"{sub.network_address + 1} – {sub.broadcast_address - 1}"
                            u_count = sub.num_addresses - 2

                        subnets_data.append(
                            {
                                "index": idx,
                                "cidr": str(sub),
                                "network": str(sub.network_address),
                                "broadcast": str(sub.broadcast_address),
                                "usable_range": u_range,
                                "usable_hosts": u_count,
                            }
                        )
        except ValueError:
            split_error = "Target prefix must be a valid integer."

    return jsonify(
        {
            "input_ip": str(iface.ip),
            "cidr": str(net),
            "prefixlen": net.prefixlen,
            "network_address": str(net.network_address),
            "broadcast_address": str(net.broadcast_address),
            "netmask": str(net.netmask),
            "wildcard": str(net.hostmask),
            "first_host": first_host,
            "last_host": last_host,
            "total_addresses": net.num_addresses,
            "usable_hosts": usable_hosts,
            "classification": classify_ip(iface.ip),
            "ip_binary": to_binary_octets(iface.ip),
            "mask_binary": to_binary_octets(net.netmask),
            "subnets": subnets_data,
            "split_error": split_error,
        }
    )


if __name__ == "__main__":
    app.run(debug=True)