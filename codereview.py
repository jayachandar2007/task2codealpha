import argparse
import sys
from datetime import datetime, timezone

from scapy.all import (
    ICMP,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    IP,
    IPv6,
    TCP,
    UDP,
    sniff,
)
from scapy.error import Scapy_Exception


MAX_COUNT = 1000
MAX_TIMEOUT_SECONDS = 300.0


def bounded_count(value: str) -> int:
    try:
        count = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("count must be an integer") from exc

    if not 1 <= count <= MAX_COUNT:
        raise argparse.ArgumentTypeError(
            f"count must be between 1 and {MAX_COUNT}"
        )
    return count


def bounded_timeout(value: str) -> float:
    try:
        timeout = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be a number") from exc

    if not 0 < timeout <= MAX_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError(
            f"timeout must be greater than 0 and at most {MAX_TIMEOUT_SECONDS:g} seconds"
        )
    return timeout


def describe(packet) -> None:
    if IP in packet:
        network = packet[IP]
        protocol_number = network.proto
    elif IPv6 in packet:
        network = packet[IPv6]
        protocol_number = network.nh
    else:
        return

    if TCP in packet:
        transport = packet[TCP]
        protocol = "TCP"
        detail = f"{transport.sport} -> {transport.dport}"
    elif UDP in packet:
        transport = packet[UDP]
        protocol = "UDP"
        detail = f"{transport.sport} -> {transport.dport}"
    elif (
        ICMP in packet
        or ICMPv6EchoRequest in packet
        or ICMPv6EchoReply in packet
    ):
        transport = None
        protocol = "ICMP"
        detail = ""
    else:
        transport = None
        protocol = f"IP protocol {protocol_number}"
        detail = ""

    payload_size = len(bytes(transport.payload)) if transport else 0
    timestamp = datetime.fromtimestamp(
        float(packet.time), tz=timezone.utc
    ).isoformat(timespec="milliseconds")

    print(
        f"{timestamp} {protocol:>15} "
        f"{network.src} -> {network.dst} "
        f"{detail} payload={payload_size}B"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Display IP packet metadata on an authorized interface."
    )
    parser.add_argument("--iface", required=True, help="Interface to capture on")
    parser.add_argument(
        "--count",
        type=bounded_count,
        default=50,
        help=f"Maximum packets to capture (1-{MAX_COUNT}; default: 50)",
    )
    parser.add_argument(
        "--timeout",
        type=bounded_timeout,
        default=30.0,
        help=f"Capture duration in seconds (0-{MAX_TIMEOUT_SECONDS:g}; default: 30)",
    )
    args = parser.parse_args()

    try:
        sniff(
            iface=args.iface,
            filter="ip or ip6",
            prn=describe,
            store=False,
            count=args.count,
            timeout=args.timeout,
        )
    except (OSError, Scapy_Exception) as exc:
        parser.error(f"packet capture failed: {exc}")
    except KeyboardInterrupt:
        print("\nCapture interrupted.", file=sys.stderr)


if __name__ == "__main__":
    main()