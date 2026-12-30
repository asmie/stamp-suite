#!/usr/bin/env python3
"""Collect a read-only Linux NIC inventory for one STAMP lab endpoint."""

import argparse
from datetime import datetime, timezone
import hashlib
from ipaddress import ip_address
import json
import os
from pathlib import Path
import platform
import re
import subprocess

if __package__:
    from .lag_evidence import snapshot
else:
    from lag_evidence import snapshot


EXIT = {"candidate": 0, "fail": 1, "unavailable": 2, "unsupported": 3}
NET = Path("/sys/class/net")
READ_ERRORS = (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, AttributeError)


def interface(value):
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", value):
        raise ValueError("invalid interface name")
    return value


def endpoint(value):
    addr = ip_address(value)
    if (addr.is_unspecified or addr.is_multicast or addr.is_loopback or "%" in value
            or (addr.version == 6 and (addr.is_link_local or addr.ipv4_mapped))):
        raise ValueError("expected an unambiguous unicast address")
    return addr


def query(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=10,
                            env={**os.environ, "LC_ALL": "C"})
    if result.returncode or not result.stdout.strip():
        raise ValueError(f"{' '.join(args)} exited {result.returncode}: "
                         f"{result.stderr.strip() or 'empty output'}")
    return result.stdout


def sha256(path):
    if not path.is_file() or not path.stat().st_size:
        raise ValueError(f"{path}: expected a nonempty regular file")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def timestamp_modes(text):
    """Parse both bare mode names and older ethtool names with kernel annotations."""
    sections = {}
    section = None
    for line in text.splitlines():
        if line.startswith((" ", "\t")) and section is not None and line.strip():
            sections[section].append(line.split()[0])
        elif ":" in line:
            section, value = line.split(":", 1)
            if section in sections:
                raise ValueError(f"duplicate ethtool section {section}")
            sections[section] = [value.strip()] if value.strip() else []
    phc, = sections["PTP Hardware Clock"]
    if phc != "none" and not re.fullmatch("[0-9]+", phc):
        raise ValueError("invalid PHC index")
    return {
        "phc": None if phc == "none" else int(phc),
        "capabilities": sections["Capabilities"],
        "tx": sections["Hardware Transmit Timestamp Modes"],
        "rx": sections["Hardware Receive Filter Modes"],
    }


def inspect_port(name, port):
    port["ethtool_T"] = query("ethtool", "-T", name)
    modes = port["timestamping"] = timestamp_modes(port["ethtool_T"])
    port["ethtool_i"] = query("ethtool", "-i", name)
    port["ethtool_k"] = query("ethtool", "-k", name)
    if not re.search(r"^driver:[ \t]*\S+", port["ethtool_i"], re.M):
        raise ValueError("missing driver information")
    if not re.search(r"^\S+: (?:on|off)\b", port["ethtool_k"], re.M):
        raise ValueError("missing offload information")
    device = NET / name / "device"
    if not device.exists():
        return [f"{name}: no backing device in sysfs"]
    port["modalias"] = (device / "modalias").read_text().strip()
    if not port["modalias"]:
        raise ValueError("missing device identity")
    missing = []
    if modes["phc"] is None:
        missing.append("PHC")
    for cap in ("hardware-transmit", "hardware-receive", "hardware-raw-clock"):
        if cap not in modes["capabilities"]:
            missing.append(cap)
    # Match the filters requested by request_nic_hw_timestamping. A NIC
    # limited to PTP packets cannot provide RX timestamps for STAMP probes.
    if "on" not in modes["tx"]:
        missing.append("TX on")
    if "all" not in modes["rx"]:
        missing.append("RX all")
    return [f"{name}: missing {item}" for item in missing]


def collect(args, report):
    if platform.system() != "Linux":
        return "unsupported", ["Linux required"]
    report["binary_sha256"] = sha256(args.binary)
    name = args.interface
    link, = json.loads(query("ip", "-j", "-d", "address", "show", "dev", name))
    report["link"] = link
    flags = set(link["flags"])
    if (link["ifname"] != name or "master" in link or "NO-CARRIER" in flags
            or not {"UP", "LOWER_UP"} <= flags):
        return "fail", ["expected the selected interface up, with carrier and no master"]
    if link["link_type"] != "ether":
        return "unsupported", ["expected Ethernet"]
    if args.local not in {ip_address(a["local"]) for a in link["addr_info"]
                          if not a.get("tentative") and not a.get("dadfailed")}:
        return "fail", [f"{args.local} is not usable on {name}"]
    route, = json.loads(query("ip", "-j", "route", "get", str(args.peer), "from", str(args.local)))
    report["route"] = route
    if route["dev"] != name or route.get("type", "unicast") != "unicast":
        return "fail", [f"expected a unicast route through {name}"]

    info = link.get("linkinfo", {})
    if args.members:
        config = info.get("info_data", {})
        if (info.get("info_kind") != "bond" or config.get("mode") != "balance-xor"
                or config.get("xmit_hash_policy") != "layer3+4"):
            return "fail", ["expected a balance-xor bond with layer3+4 hashing"]
        rows = report["members"] = json.loads(query("ip", "-j", "link", "show", "master", name))
        try:
            ports = snapshot(rows, set(args.members))
        except ValueError as error:
            return "fail", [str(error)]
        if any(port["master"] != name for port in ports.values()):
            return "fail", ["unexpected bond master"]
    elif info.get("info_kind"):
        return "unsupported", ["expected a single device or a bond with --members"]

    issues = []
    unavailable = []
    report["ports"] = {}
    for port in args.members or [name]:
        report["ports"][port] = {}
        try:
            issues.extend(inspect_port(port, report["ports"][port]))
        except READ_ERRORS as error:
            unavailable.append(f"{port}: {error}")
    if unavailable:
        return "unavailable", unavailable + issues
    return ("unsupported" if issues else "candidate"), issues


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=["sender", "reflector"], required=True)
    parser.add_argument("--revision", required=True, help="full commit ID of the build")
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--local", required=True, type=endpoint)
    parser.add_argument("--peer", required=True, type=endpoint)
    parser.add_argument("--interface", required=True, type=interface)
    parser.add_argument("--members", nargs=2, type=interface, metavar=("PORT1", "PORT2"))
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", args.revision):
        parser.error("expected a full commit ID")
    if args.local == args.peer or args.local.version != args.peer.version:
        parser.error("expected distinct endpoints of one address family")
    if args.members and len({args.interface, *args.members}) != 3:
        parser.error("expected a bond and two distinct ports")
    report = {
        "schema": 1, "role": args.role, "declared_revision": args.revision,
        "collected_at": datetime.now(timezone.utc).isoformat(), "kernel": platform.release(),
        "local": str(args.local), "peer": str(args.peer), "interface": args.interface,
        "expected_members": args.members,
    }
    try:
        status, reasons = collect(args, report)
    except READ_ERRORS as error:
        status, reasons = "unavailable", [str(error)]
    print(json.dumps({**report, "status": status, "reasons": reasons}, indent=2))
    return EXIT[status]


if __name__ == "__main__":
    raise SystemExit(main())
