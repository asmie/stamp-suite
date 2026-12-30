#!/usr/bin/env python3
"""Measure local PHC offsets against CLOCK_REALTIME for a Linux NIC inventory."""

import argparse
from datetime import datetime, timezone
import hashlib
from ipaddress import ip_address
import json
import os
from pathlib import Path
import platform
import time

if __package__:
    from . import nic_inventory as nic
    from .lag_evidence import snapshot
else:
    import nic_inventory as nic
    from lag_evidence import snapshot


EXIT = {"measured": 0, "fail": 1, "unavailable": 2, "unsupported": 3}
NS = 1_000_000_000


class InventoryMismatch(ValueError):
    """The host no longer matches the recorded NIC inventory."""


def sample(clock_id, count):
    """Keep the system reads adjacent to the PHC read, outside the analysis."""
    read = time.clock_gettime_ns
    system = time.CLOCK_REALTIME
    return [(read(system), read(clock_id), read(system)) for _ in range(count)]


def read_phc(index, count):
    fd = os.open(f"/dev/ptp{index}", os.O_RDONLY | os.O_NOFOLLOW)
    try:
        # Linux FD_TO_CLOCKID, see clock_gettime(2), Dynamic clocks.
        return sample((~fd << 3) | 3, count)
    finally:
        os.close(fd)


def analyze(samples, correction_ns):
    """Report the narrowest bracket and bound every observed residual separately."""
    previous = None
    for before, phc, after in samples:
        if after < before or (previous and before < previous[0]):
            raise ValueError("CLOCK_REALTIME regressed")
        if previous and phc < previous[1]:
            raise ValueError("PHC regressed")
        previous = after, phc

    best = min(range(len(samples)), key=lambda i: samples[i][2] - samples[i][0])
    start, device, end = samples[best]
    width = end - start
    offset = device - (start + width // 2)
    low = min(phc - after for _, phc, after in samples) - correction_ns
    high = max(phc - before for before, phc, _ in samples) - correction_ns
    return {
        "best_sample": best,
        "phc_minus_system_ns": offset,
        "residual_ns": offset - correction_ns,
        "read_uncertainty_ns": (width + 1) // 2,
        "all_residuals_min_ns": low,
        "all_residuals_max_ns": high,
        "max_abs_residual_ns": max(abs(low), abs(high)),
    }


def clock_groups(inventory):
    """Check the live interface identity and group ports sharing a single PHC."""
    name = nic.interface(inventory["interface"])
    link, = json.loads(nic.query("ip", "-j", "address", "show", "dev", name))
    addresses = {ip_address(addr["local"]) for addr in link["addr_info"]
                 if not addr.get("tentative") and not addr.get("dadfailed")}
    if (any(link[k] != inventory["link"][k] for k in ("ifname", "ifindex", "address"))
            or link["ifname"] != name or ip_address(inventory["local"]) not in addresses):
        raise InventoryMismatch(f"{name}: interface identity or local address changed")
    members = inventory["expected_members"]
    if members is not None:
        if (not isinstance(members, list) or len(members) != 2
                or len(set(members)) != 2 or name in members):
            raise ValueError("invalid inventory members")
        previous = snapshot(inventory["members"], set(members))
        rows = json.loads(nic.query("ip", "-j", "link", "show", "master", name))
        try:
            current = snapshot(rows, set(members))
        except ValueError as error:
            raise InventoryMismatch(str(error)) from error
        for port in members:
            if (previous[port]["ifindex"] != current[port]["ifindex"]
                    or current[port]["master"] != name):
                raise InventoryMismatch(f"{port}: bond membership changed")
    ports = inventory["ports"]
    if set(members or [name]) != ports.keys():
        raise ValueError("incomplete inventory port set")
    groups = {}
    for port in ports:
        index = ports[port]["timestamping"]["phc"]
        if type(index) is not int or index < 0:
            raise ValueError(f"{port}: invalid inventory PHC")
        live = nic.timestamp_modes(nic.query("ethtool", "-T", nic.interface(port)))
        if live["phc"] != index:
            raise InventoryMismatch(f"{port}: PHC mapping changed")
        groups.setdefault(index, []).append(port)
    return groups


def collect(args, report):
    if platform.system() != "Linux":
        return "unsupported", ["Linux required"]
    raw = args.inventory.read_bytes()
    report["inventory_sha256"] = hashlib.sha256(raw).hexdigest()
    inventory = json.loads(raw)
    if (type(inventory["schema"]) is not int or inventory["schema"] != 1
            or inventory["role"] not in ("sender", "reflector")):
        raise ValueError("unknown inventory schema or role")
    for key in ("role", "declared_revision", "binary_sha256", "local", "peer", "interface"):
        report[key] = inventory[key]
    if inventory["status"] != "candidate":
        status = inventory["status"]
        if status not in ("fail", "unavailable", "unsupported"):
            raise ValueError("unknown inventory status")
        return status, ["inventory is not a candidate", *inventory["reasons"]]

    if args.sync_log:
        report["sync_log_sha256"] = nic.sha256(args.sync_log)
    groups = clock_groups(inventory)
    clocks = report["clocks"] = {}
    failures, unavailable = [], []
    for index, ports in groups.items():
        name = f"ptp{index}"
        clock = clocks[name] = {"ports": ports}
        try:
            samples = clock["samples_ns"] = read_phc(index, args.samples)
            summary = analyze(samples, (args.tai_utc_seconds or 0) * NS)
        except OSError as error:
            unavailable.append(f"{name}: {error}")
            continue
        except ValueError as error:
            failures.append(f"{name}: {error}")
            continue
        clock.update(summary)
        if (args.max_residual_ns is not None
                and summary["max_abs_residual_ns"] > args.max_residual_ns):
            failures.append(f"{name}: samples do not establish the requested residual bound")
    if unavailable:
        return "unavailable", unavailable + failures
    return ("fail" if failures else "measured"), failures


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--phase", choices=("before", "after"), required=True)
    parser.add_argument("--system-source", required=True, type=str.strip)
    parser.add_argument("--phc-source", required=True, type=str.strip)
    parser.add_argument("--phc-scale", choices=("utc", "tai"), required=True)
    parser.add_argument("--tai-utc-seconds", type=int, help="required for TAI PHCs only")
    parser.add_argument("--sync-log", type=Path, help="hash a saved clock discipline log")
    parser.add_argument("--samples", type=int, default=9, help="reads per distinct PHC (1-1000)")
    parser.add_argument("--max-residual-ns", type=int, help="optional absolute local offset limit")
    args = parser.parse_args(argv)
    if not args.system_source or not args.phc_source:
        parser.error("expected a description of both clock sources")
    if (args.phc_scale == "tai") != (args.tai_utc_seconds is not None):
        parser.error("--phc-scale tai requires --tai-utc-seconds, UTC requires omitting it")
    if not 1 <= args.samples <= 1000:
        parser.error("expected 1 to 1000 samples")
    if args.max_residual_ns is not None and args.max_residual_ns < 0:
        parser.error("expected a nonnegative residual limit")
    report = {
        "schema": 1, "phase": args.phase, "collected_at": datetime.now(timezone.utc).isoformat(),
        "declared_system_source": args.system_source, "declared_phc_source": args.phc_source,
        "declared_phc_scale": args.phc_scale, "declared_tai_utc_seconds": args.tai_utc_seconds,
        "requested_samples": args.samples, "limit_ns": args.max_residual_ns,
    }
    try:
        status, reasons = collect(args, report)
    except InventoryMismatch as error:
        status, reasons = "fail", [str(error)]
    except nic.READ_ERRORS as error:
        status, reasons = "unavailable", [str(error)]
    print(json.dumps({**report, "status": status, "reasons": reasons}, indent=2))
    return EXIT[status]


if __name__ == "__main__":
    raise SystemExit(main())
