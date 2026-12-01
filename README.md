# Security Final Project

**Team members:** Caio Nunes, Jimmy Rashed, Sarah Soucy

## Python packet sniffer

Sniffy uses Scapy to capture packets on a selected network interface. It summarizes IPv4 and IPv6 traffic in the terminal and can save captured packets to a PCAP file.

## Setup

1. Install Python 3.10 or newer. On Windows, also install the [Npcap capture driver](https://npcap.com/#download).
2. Open a terminal in the directory containing `sniffer.py` and install Scapy with `python -m pip install scapy`. Use `python3` throughout if that is how your system starts Python 3.
3. Run with capture privileges. On Windows, open the terminal as Administrator if Npcap restricts capture. On Linux or macOS, use an account or command with permission to capture packets. On Linux, BPF filters may require libpcap or tcpdump. [Scapy installation guide](https://scapy.readthedocs.io/en/stable/installation.html)

## Usage

```text
python sniffer.py --help
python sniffer.py --list-interfaces
python sniffer.py --interface "<interface>" [options]
```

Replace `<interface>` with the exact name returned by the interface list. Keep quotes around names containing spaces. The default view shows the time, destination IP, protocol details, and reverse DNS result. Verbose mode adds the source IP and packet size. The script reports TCP and UDP ports and IPv4 ICMP types. Other IP traffic is labeled `Other`, and non-IP packets are omitted from the terminal.

| Argument                               | Effect                                                                                                                                                              |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-h`, `--help`                         | Show usage and exit.                                                                                                                                                |
| `-l`, `--list-interfaces`              | List capture interfaces and exit.                                                                                                                                   |
| `-i NAME`, `--interface NAME`          | Select an interface. Required for capture.                                                                                                                          |
| `-c N`, `--count N`                    | Stop after capturing N packets. The default, `0`, applies no packet count limit.                                                                                    |
| `-t SECONDS`, `--timeout SECONDS`      | Stop after this many seconds. By default there is no time limit.                                                                                                    |
| `-f EXPRESSION`, `--filter EXPRESSION` | Apply a BPF capture filter such as `"icmp"`. With no filter, capture accepts all traffic available to the interface.                                                |
| `-o FILE`, `--output FILE`             | Save captured packets to a PCAP when the capture ends and at least one packet was captured. Use a fresh filename for each run if you need to keep previous results. |
| `-v`, `--verbose`                      | Include source IP and packet size in the terminal.                                                                                                                  |
| `--ignore-dns`                         | Skip reverse DNS lookups and omit the DNS field in the terminal. DNS packets can still appear as UDP or TCP and can still be saved.                                 |
| `--ignore-unresolved`                  | Hide terminal rows for destinations with no reverse DNS result, including private or local addresses. Incompatible with `--ignore-dns`.                             |
| `--dns-timeout SECONDS`                | Set Python's default timeout for new sockets (default `1.0`). The OS reverse resolver may take longer.                                                              |

Capture stops at the first limit reached or when you press Ctrl+C.

## Feature walkthrough

Each step below tests one feature. Replace `<interface>` with an active interface name from `python sniffer.py -l`, such as `"Wi-Fi"` or `"Ethernet"`. Start the sniffer in one terminal, then run the step's `curl` command in a second terminal while the capture is running to generate traffic.

Use `curl.exe` rather than `curl` in Windows PowerShell, where `curl` is an alias for `Invoke-WebRequest`. On Linux or macOS, use `curl` and replace `NUL` with `/dev/null`.

### 1. Capture and filter

Choose an interface, apply a filter, and set a packet or time limit.

```powershell
python sniffer.py -i "<interface>" -f "tcp port 443" -c 10 -t 30
```

Test it from a second terminal by making an HTTPS request:

```powershell
curl.exe -s -o NUL https://example.com
```

Only HTTPS traffic (TCP port 443) is shown. The capture stops after 10 packets or 30 seconds, whichever comes first.

### 2. Read the packet summary

See IP addresses, TCP or UDP ports, and ICMP types. Verbose mode adds the source address and packet size.

```powershell
python sniffer.py -i "<interface>" -c 15 -t 30 -v
```

Test it from a second terminal by making a plain HTTP request:

```powershell
curl.exe -s -o NUL http://example.com
```

Each row shows the source and destination IPs, the protocol with ports (for example `TCP 51234 -> 80`), and the size in bytes. The DNS lookup curl makes first may also appear as `UDP ... -> 53`. To see ICMP types as well, run `ping 8.8.8.8` during the capture: type 8 is an echo request and type 0 is an echo reply.

### 3. Skip lookups or save a capture

Use `--ignore-dns` to skip reverse DNS in the terminal. Use `-o` to save captured packets to a PCAP file.

```powershell
python sniffer.py -i "<interface>" -c 20 -t 30 --ignore-dns -o capture.pcap
```

Test it from a second terminal by making a few requests:

```powershell
curl.exe -s -o NUL https://example.com -o NUL https://www.wikipedia.org
```

Rows appear without the `DNS:` field, and the script prints `Saved N packets to 'capture.pcap'` when it finishes. Open `capture.pcap` in Wireshark to confirm the saved packets.

## Flowchart of script operation

![Flowchart](./mermaid-diagram.png)

## Windows demo

Run these commands in the first terminal. Replace `<loopback interface>` with the exact loopback entry from the interface list, which may contain `NPF_Loopback`. [Npcap loopback reference](https://npcap.com/guide/npcap-devguide.html#for-software-that-uses-npcap-loopback-feature)

```powershell
python sniffer.py -l
python sniffer.py -i "<loopback interface>" -f "icmp" -c 4 -t 15 -v --ignore-dns -o demo.pcap
```

While the sniffer is running, generate two local pings in a second terminal.

```powershell
ping -4 -n 2 127.0.0.1
```

Point out the loopback addresses and ICMP types. Type 8 is an echo request and type 0 is an echo reply. The script stops after four captured packets or 15 seconds, then reports the saved file if it captured any packets. Open `demo.pcap` in Wireshark to verify the capture. If no rows appear, confirm the loopback interface and start the ping while the capture is running.

## How do you protect yourself against packet sniffing?

Use HTTPS for web traffic and heed certificate warnings. TLS encrypts the application data, so someone passively capturing packets cannot read information such as passwords or message contents. A capture can still reveal metadata such as IP addresses, timing, and packet sizes. You should also use a VPN, which can encrypt traffic routed through its tunnel between your device and the VPN endpoint.
