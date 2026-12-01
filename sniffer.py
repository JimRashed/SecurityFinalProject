import argparse
import ipaddress
import socket
import sys
from datetime import datetime
from functools import lru_cache
from scapy.all import *


@lru_cache(maxsize=1024)
def reverse_dns_lookup(ip_addr: str) -> tuple[str | None, str | None]:
    """Perform a cached reverse DNS lookup for an IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_addr)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast:
            return None, "Private/Local IP"
    except ValueError:
        return None, "Invalid IP"

    try:
        hostname, _, _ = socket.gethostbyaddr(ip_addr)
        return hostname, None
    except (socket.herror, socket.gaierror) as e:
        return None, str(e)


def format_transport_info(packet) -> str:
    """Extract protocol and port details from a packet."""
    if packet.haslayer(TCP):
        return f"TCP {packet[TCP].sport} -> {packet[TCP].dport}"
    if packet.haslayer(UDP):
        return f"UDP {packet[UDP].sport} -> {packet[UDP].dport}"
    if packet.haslayer(ICMP):
        return f"ICMP (type={packet[ICMP].type})"
    return "Other"


def process_packet(packet, args) -> None:
    """Callback executed for each captured packet."""
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
    elif packet.haslayer(IPv6):
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
    else:
        return

    dns_suffix = ""
    if not args.ignore_dns:
        hostname, error = reverse_dns_lookup(dst_ip)
        if error and args.ignore_unresolved:
            return
        dns_display = hostname if hostname else f"Unresolved ({error})"
        dns_suffix = f" | DNS: {dns_display}"

    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    transport = format_transport_info(packet)
    if args.verbose:
        print(
            f"[{timestamp}] {src_ip} -> {dst_ip} | {transport} | "
            f"Size: {len(packet)}B{dns_suffix}"
        )
    else:
        print(f"[{timestamp}] {dst_ip:<15} | {transport:<18}{dns_suffix}".rstrip())


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Network packet sniffer with cached reverse DNS resolution.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    parser.add_argument(
        "-i", "--interface",
        help="Network interface to sniff on (e.g., eth0, Ethernet, Wi-Fi).",
    )
    parser.add_argument(
        "-l", "--list-interfaces",
        action="store_true",
        help="List all available network interfaces and exit.",
    )
    parser.add_argument(
        "-c", "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = unlimited until Ctrl+C).",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=None,
        help="Stop sniffing after N seconds.",
    )
    parser.add_argument(
        "-f", "--filter",
        type=str,
        default="",
        help='Berkeley Packet Filter (BPF) string (e.g., "tcp port 443", "udp", "host 8.8.8.8").',
    )
    parser.add_argument(
        "-o", "--output",
        type=str,
        default=None,
        help="Save captured packets to a .pcap file (e.g., capture.pcap).",
    )
    dns_display_options = parser.add_mutually_exclusive_group()
    dns_display_options.add_argument(
        "--ignore-dns",
        action="store_true",
        help="Skip reverse DNS lookups and omit DNS from terminal output.",
    )
    dns_display_options.add_argument(
        "--ignore-unresolved",
        action="store_true",
        help="Hide terminal rows with no destination hostname.",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Display source IP and packet byte size.",
    )
    parser.add_argument(
        "--dns-timeout",
        type=float,
        default=1.0,
        help="Default timeout for new sockets in seconds. The OS resolver may take longer.",
    )

    return parser.parse_args()


def list_interfaces() -> None:
    """Print interfaces by friendly name (e.g. "Wi-Fi") rather than raw device IDs."""
    ifaces = sorted(conf.ifaces.values(), key=lambda i: i.name.lower())
    if not ifaces:
        print("No network interfaces found.")
        return

    name_width = max(len("Name"), *(len(i.name) for i in ifaces))
    ip_width = max(len("IP"), *(len(i.ip or "-") for i in ifaces))
    print("Available network interfaces (use the Name with -i):\n")
    print(f"  {'Name':<{name_width}}  {'IP':<{ip_width}}  Description")
    print(f"  {'-' * name_width}  {'-' * ip_width}  {'-' * 11}")
    for iface in ifaces:
        print(f"  {iface.name:<{name_width}}  {iface.ip or '-':<{ip_width}}  {iface.description or ''}")


def main() -> None:
    args = parse_arguments()

    if args.list_interfaces:
        list_interfaces()
        sys.exit(0)

    if not args.interface:
        print("Error: --interface (-i) is required unless using --list-interfaces.\n")
        sys.exit(1)

    socket.setdefaulttimeout(args.dns_timeout)

    print(f"[*] Starting capture on interface: {args.interface}")
    if args.filter:
        print(f"[*] BPF Filter: '{args.filter}'")
    if args.count > 0:
        print(f"[*] Packet limit: {args.count}")
    if args.timeout:
        print(f"[*] Timeout: {args.timeout}s")
    print("[*] Press Ctrl+C to stop.\n")

    try:
        packets = sniff(
            iface=args.interface,
            count=args.count,
            timeout=args.timeout,
            filter=args.filter,
            store=bool(args.output),  # Only keep packets in RAM if saving to PCAP
            prn=lambda pkt: process_packet(pkt, args),
        )

        if args.output and packets:
            wrpcap(args.output, packets)
            print(f"\n[+] Saved {len(packets)} packets to '{args.output}'.")

    except PermissionError:
        print("\n[!] Permission denied: Packet sniffing requires root/Administrator privileges.")
        sys.exit(1)
    except OSError as e:
        print(f"\n[!] Interface or filter error: {e}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[*] Capture stopped by user.")


if __name__ == "__main__":
    main()
