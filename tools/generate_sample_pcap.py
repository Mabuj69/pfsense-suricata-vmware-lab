"""Write reproducible Ethernet fixtures to disk without sending packets."""

from pathlib import Path
import socket
import struct


CLIENT = "192.168.10.10"
SERVER = "192.168.20.20"
CLIENT_MAC = bytes.fromhex("02000000000a")
GATEWAY_MAC = bytes.fromhex("020000000001")
START_SECONDS = 1_798_156_800


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_packet(source: str, destination: str, protocol: int, payload: bytes, ident: int) -> bytes:
    src = socket.inet_aton(source)
    dst = socket.inet_aton(destination)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0, 64, protocol, 0, src, dst)
    value = checksum(header)
    header = header[:10] + struct.pack("!H", value) + header[12:]
    return header + payload


def ethernet(source: str, destination: str, protocol: int, payload: bytes, ident: int) -> bytes:
    if source == CLIENT:
        source_mac, destination_mac = CLIENT_MAC, GATEWAY_MAC
    else:
        source_mac, destination_mac = GATEWAY_MAC, CLIENT_MAC
    return destination_mac + source_mac + struct.pack("!H", 0x0800) + ipv4_packet(source, destination, protocol, payload, ident)


def tcp_packet(source: str, destination: str, source_port: int, destination_port: int,
               sequence: int, acknowledgement: int, flags: int, payload: bytes = b"") -> bytes:
    src = socket.inet_aton(source)
    dst = socket.inet_aton(destination)
    header = struct.pack("!HHIIHHHH", source_port, destination_port, sequence, acknowledgement,
                         (5 << 12) | flags, 64240, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(header) + len(payload))
    value = checksum(pseudo + header + payload)
    header = header[:16] + struct.pack("!H", value) + header[18:]
    return ethernet(source, destination, 6, header + payload, next_ident())


def icmp_packet(source: str, destination: str, kind: int, sequence: int) -> bytes:
    payload = b"suricata-lab"
    message = struct.pack("!BBHHH", kind, 0, 0, 0x1234, sequence) + payload
    message = message[:2] + struct.pack("!H", checksum(message)) + message[4:]
    return ethernet(source, destination, 1, message, next_ident())


ident = 1
packets: list[bytes] = []


def next_ident() -> int:
    global ident
    current = ident
    ident += 1
    return current


def add(packet: bytes) -> None:
    packets.append(packet)


def http_exchange(source_port: int, uri: str, body: bytes) -> None:
    client_seq = 30_000 + source_port
    server_seq = 70_000 + source_port

    add(tcp_packet(CLIENT, SERVER, source_port, 8000, client_seq, 0, 0x02))
    add(tcp_packet(SERVER, CLIENT, 8000, source_port, server_seq, client_seq + 1, 0x12))
    add(tcp_packet(CLIENT, SERVER, source_port, 8000, client_seq + 1, server_seq + 1, 0x10))

    request = (f"GET {uri} HTTP/1.0\r\nHost: 192.168.20.20:8000\r\nUser-Agent: lab-client\r\n\r\n").encode()
    add(tcp_packet(CLIENT, SERVER, source_port, 8000, client_seq + 1, server_seq + 1, 0x18, request))
    client_end = client_seq + 1 + len(request)
    add(tcp_packet(SERVER, CLIENT, 8000, source_port, server_seq + 1, client_end, 0x10))

    response = b"HTTP/1.0 200 OK\r\nServer: lab-http\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: "
    response += str(len(body)).encode() + b"\r\n\r\n" + body
    server_end = server_seq + 1 + len(response)
    add(tcp_packet(SERVER, CLIENT, 8000, source_port, server_seq + 1, client_end, 0x18, response))
    add(tcp_packet(CLIENT, SERVER, source_port, 8000, client_end, server_end, 0x10))


def write_pcap(path: Path) -> None:
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    records = [header]
    for index, packet in enumerate(packets):
        seconds = START_SECONDS + (index // 10)
        micros = (index % 10) * 100_000
        records.append(struct.pack("<IIII", seconds, micros, len(packet), len(packet)))
        records.append(packet)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(records))


add(icmp_packet(CLIENT, SERVER, 8, 1))
add(icmp_packet(SERVER, CLIENT, 0, 1))

for source_port, destination_port in zip(range(41001, 41006), (22, 80, 443, 8000, 8080)):
    client_seq = 10_000 + source_port
    add(tcp_packet(CLIENT, SERVER, source_port, destination_port, client_seq, 0, 0x02))
    if destination_port == 8000:
        server_seq = 90_000
        add(tcp_packet(SERVER, CLIENT, destination_port, source_port, server_seq, client_seq + 1, 0x12))
        add(tcp_packet(CLIENT, SERVER, source_port, destination_port, client_seq + 1, server_seq + 1, 0x10))
        add(tcp_packet(CLIENT, SERVER, source_port, destination_port, client_seq + 1, server_seq + 1, 0x14))
    else:
        add(tcp_packet(SERVER, CLIENT, destination_port, source_port, 0, client_seq + 1, 0x14))

http_exchange(42000, "/ids-lab.txt", b"Suricata VMware lab\n")
http_exchange(42001, "/", b"Lab HTTP response\n")

output_dir = Path(__file__).resolve().parents[1] / "pcap"
write_pcap(output_dir / "lab-sample-synthetic.pcap")

# A single ordinary GET is the control for the path and SYN threshold rules.
packets.clear()
ident = 1
http_exchange(42001, "/", b"Lab HTTP response\n")
write_pcap(output_dir / "http-control-synthetic.pcap")
