"""Summarize DNS messages, TCP connection attempts and TLS server names from a job-long pcap capture."""

import collections
import contextlib
import ipaddress
import re
import struct
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import BinaryIO, Literal, NamedTuple, Optional, TypedDict, TypeVar

MAX_ROWS = 1024
MAX_FRAME_BYTES = 262144
PCAP_HEADER_BYTES = 24
PCAP_LINK_TYPE_OFFSET = 20
RECORD_HEADER_BYTES = 16
NAME_PATTERN = re.compile(r"[a-z0-9_.-]{1,253}")

ETHERNET = 1
RAW_IP = 101
LINUX_COOKED = 113
LINUX_COOKED_V2 = 276
SUPPORTED_LINK_TYPES = (ETHERNET, RAW_IP, LINUX_COOKED, LINUX_COOKED_V2)

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = (0x8100, 0x88A8)
VLAN_TAG_BYTES = 4

IPV4_MIN_HEADER_BYTES = 20
IPV4_FRAGMENT_OFFSET_MASK = 0x1FFF
IPV6_HEADER_BYTES = 40
IPV6_EXTENSION_HEADERS = (0, 43, 60)
PROTOCOL_TCP = 6
PROTOCOL_UDP = 17

UDP_HEADER_BYTES = 8
TCP_MIN_HEADER_BYTES = 20
TCP_SYN = 0x02
TCP_ACK = 0x10

DNS_PORT = 53
DNS_HEADER_BYTES = 12
DNS_TCP_LENGTH_BYTES = 2
DNS_RESPONSE_FLAG = 0x8000
DNS_RCODE_MASK = 0x000F
DNS_TYPE_A = 1
DNS_TYPE_AAAA = 28
DNS_QUESTION_TAIL_BYTES = 4
DNS_RECORD_FIXED_BYTES = 10
DNS_LABEL_POINTER = 0xC0
DNS_LABEL_RESERVED = 0x40

TLS_HANDSHAKE_RECORD_PREFIX = b"\x16\x03"
TLS_CLIENT_HELLO = b"\x01"
TLS_HANDSHAKE_TYPE_OFFSET = 5
TLS_HELLO_FIXED_BYTES = 43
TLS_SERVER_NAME_EXTENSION = 0
TLS_HOST_NAME = 0
TLS_SERVER_NAME_LIST_BYTES = 2
TLS_HOST_NAME_HEADER_BYTES = 3

Key = TypeVar("Key")


class MalformedPacket(Exception):
    pass


class CaptureFormat(NamedTuple):
    byte_order: str
    nanoseconds_per_fraction: int
    link_type: int


class Datagram(NamedTuple):
    source: str
    destination: str
    protocol: int
    payload: bytes


class Flow(NamedTuple):
    destination: str
    port: int
    source_port: int


class CapturedFrame(NamedTuple):
    header: bytes
    timestamp_ns: int
    contents: bytes


class DnsKey(NamedTuple):
    name: str
    qtype: int
    transport: Literal["udp", "tcp"]
    reply: bool
    rcode: int
    answer: Optional[str]


class ConnectionKey(NamedTuple):
    source: str
    destination: str
    port: int


class ServerNameKey(NamedTuple):
    name: str
    destination: str
    port: int


class DnsRow(TypedDict):
    name: str
    qtype: int
    transport: Literal["udp", "tcp"]
    reply: bool
    rcode: int
    answer: Optional[str]
    baseline: Literal["unavailable"]
    count: int


class ConnectionRow(TypedDict):
    source: str
    destination: str
    port: int
    count: int


class ServerNameRow(TypedDict):
    name: str
    destination: str
    port: int
    count: int


class ObserverRow(TypedDict):
    duration_ms: int
    gap: None


class NetworkRecord(TypedDict):
    interface: Literal["any"]
    dns: list[DnsRow]
    tcp_syn: list[ConnectionRow]
    tls: list[ServerNameRow]
    omitted: int
    observer: ObserverRow


PCAP_MAGICS: dict[bytes, tuple[str, int]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}


class Observations:
    def __init__(self) -> None:
        self.dns: "collections.Counter[DnsKey]" = collections.Counter()
        self.connections: "collections.Counter[ConnectionKey]" = collections.Counter()
        self.server_names: "collections.Counter[ServerNameKey]" = collections.Counter()
        self.omitted = 0

    def add_dns(self, key: DnsKey) -> None:
        self._add(self.dns, key)

    def add_connection(self, key: ConnectionKey) -> None:
        self._add(self.connections, key)

    def add_server_name(self, key: ServerNameKey) -> None:
        self._add(self.server_names, key)

    def _add(self, rows: "collections.Counter[Key]", key: Key) -> None:
        if len(rows) < MAX_ROWS or key in rows:
            rows[key] += 1
        else:
            self.omitted += 1

    def accept_name(self, raw_name: str) -> Optional[str]:
        name = raw_name.lower().rstrip(".")
        if NAME_PATTERN.fullmatch(name) is None:
            self.omitted += 1
            return None
        return name


def read_pcap(path: Path) -> NetworkRecord:
    observations = Observations()
    first_ns: Optional[int] = None
    last_ns = 0
    with path.open("rb") as capture:
        capture_format = read_capture_format(capture)
        for frame in read_frames(capture, capture_format):
            if first_ns is None:
                first_ns = frame.timestamp_ns
            last_ns = frame.timestamp_ns
            try:
                observe_frame(capture_format.link_type, frame.contents, observations)
            except MalformedPacket:
                continue
    duration_ms = 0 if first_ns is None else max(0, last_ns - first_ns) // 1_000_000
    return NetworkRecord(
        interface="any",
        dns=[
            DnsRow(
                name=key.name,
                qtype=key.qtype,
                transport=key.transport,
                reply=key.reply,
                rcode=key.rcode,
                answer=key.answer,
                baseline="unavailable",
                count=count,
            )
            for key, count in observations.dns.items()
        ],
        tcp_syn=[
            ConnectionRow(source=key.source, destination=key.destination, port=key.port, count=count)
            for key, count in observations.connections.items()
        ],
        tls=[
            ServerNameRow(name=key.name, destination=key.destination, port=key.port, count=count)
            for key, count in observations.server_names.items()
        ],
        omitted=observations.omitted,
        observer=ObserverRow(duration_ms=duration_ms, gap=None),
    )


def frames_accepted_by(
    capture: BinaryIO, accepts: Callable[[Datagram], bool]
) -> Iterator[tuple[CapturedFrame, Datagram]]:
    capture_format = read_capture_format(capture)
    for frame in read_frames(capture, capture_format):
        try:
            datagram = frame_datagram(capture_format.link_type, frame.contents)
            if datagram is not None and accepts(datagram):
                yield frame, datagram
        except MalformedPacket:
            continue


def is_flow_of(datagram: Datagram, flows: frozenset[Flow]) -> bool:
    if datagram.protocol != PROTOCOL_TCP:
        return False
    source_port, destination_port = unpack(">HH", datagram.payload, 0)
    return Flow(datagram.destination, destination_port, source_port) in flows


def dns_keys(datagram: Datagram) -> list[DnsKey]:
    observations = Observations()
    if datagram.protocol == PROTOCOL_UDP:
        observe_udp(datagram, observations)
    return list(observations.dns)


def write_job_capture(
    machine_capture: Path, job_capture: Path, flows: frozenset[Flow], private_addresses: frozenset[str]
) -> None:
    contacted = {flow.destination for flow in flows}
    served = Observations()
    with machine_capture.open("rb") as capture:
        for _, datagram in frames_accepted_by(capture, lambda datagram: is_flow_of(datagram, flows)):
            with contextlib.suppress(MalformedPacket):
                observe_tcp(datagram, served)
    own_names = {key.name for key in served.server_names}

    def is_lookup_of_the_job(datagram: Datagram) -> bool:
        return any(
            key.answer in contacted and (key.name in own_names or key.answer in private_addresses)
            for key in dns_keys(datagram)
        )

    with machine_capture.open("rb") as capture, job_capture.open("xb") as output:
        output.write(capture.read(PCAP_HEADER_BYTES))
        capture.seek(0)
        for frame, _ in frames_accepted_by(
            capture, lambda datagram: is_flow_of(datagram, flows) or is_lookup_of_the_job(datagram)
        ):
            output.write(frame.header + frame.contents)


def read_capture_format(capture: BinaryIO) -> CaptureFormat:
    header = capture.read(PCAP_HEADER_BYTES)
    if len(header) < PCAP_HEADER_BYTES or header[:4] not in PCAP_MAGICS:
        raise ValueError("Not a pcap capture")
    byte_order, nanoseconds_per_fraction = PCAP_MAGICS[header[:4]]
    (link_type,) = struct.unpack_from(byte_order + "I", header, PCAP_LINK_TYPE_OFFSET)
    if link_type not in SUPPORTED_LINK_TYPES:
        raise ValueError(f"Unsupported capture link type {link_type}")
    return CaptureFormat(byte_order, nanoseconds_per_fraction, link_type)


def read_frames(capture: BinaryIO, capture_format: CaptureFormat) -> Iterator[CapturedFrame]:
    while True:
        header = capture.read(RECORD_HEADER_BYTES)
        if len(header) < RECORD_HEADER_BYTES:
            return
        seconds, fraction, captured, _ = struct.unpack(capture_format.byte_order + "IIII", header)
        if captured > MAX_FRAME_BYTES:
            raise ValueError("Corrupt capture record")
        frame = capture.read(captured)
        if len(frame) < captured:
            return
        timestamp_ns = seconds * 1_000_000_000 + fraction * capture_format.nanoseconds_per_fraction
        yield CapturedFrame(header, timestamp_ns, frame)


def take(data: bytes, offset: int, length: int) -> bytes:
    if len(data) < offset + length:
        raise MalformedPacket
    return data[offset : offset + length]


def rest(data: bytes, offset: int) -> bytes:
    take(data, offset, 0)
    return data[offset:]


def unpack(fmt: str, data: bytes, offset: int) -> tuple[int, ...]:
    return struct.unpack(fmt, take(data, offset, struct.calcsize(fmt)))


def frame_datagram(link_type: int, frame: bytes) -> Optional[Datagram]:
    packet = ip_packet(link_type, frame)
    return None if packet is None else parse_datagram(packet)


def observe_frame(link_type: int, frame: bytes, observations: Observations) -> None:
    datagram = frame_datagram(link_type, frame)
    if datagram is None:
        return
    if datagram.protocol == PROTOCOL_UDP:
        observe_udp(datagram, observations)
    elif datagram.protocol == PROTOCOL_TCP:
        observe_tcp(datagram, observations)


def ip_packet(link_type: int, frame: bytes) -> Optional[bytes]:
    if link_type == RAW_IP:
        return frame
    if link_type == LINUX_COOKED:
        header_bytes, protocol_offset = 16, 14
    elif link_type == LINUX_COOKED_V2:
        header_bytes, protocol_offset = 20, 0
    else:
        header_bytes, protocol_offset = 14, 12
    (protocol,) = unpack(">H", frame, protocol_offset)
    while link_type == ETHERNET and protocol in ETHERTYPE_VLAN:
        (protocol,) = unpack(">H", frame, header_bytes + 2)
        header_bytes += VLAN_TAG_BYTES
    if protocol not in (ETHERTYPE_IPV4, ETHERTYPE_IPV6):
        return None
    return rest(frame, header_bytes)


def parse_datagram(packet: bytes) -> Optional[Datagram]:
    version = take(packet, 0, 1)[0] >> 4
    if version == 4:
        header = take(packet, 0, IPV4_MIN_HEADER_BYTES)
        header_bytes = (header[0] & 0x0F) * 4
        (fragment,) = unpack(">H", header, 6)
        if header_bytes < IPV4_MIN_HEADER_BYTES or fragment & IPV4_FRAGMENT_OFFSET_MASK:
            return None
        return Datagram(
            str(ipaddress.IPv4Address(header[12:16])),
            str(ipaddress.IPv4Address(header[16:20])),
            header[9],
            rest(packet, header_bytes),
        )
    if version == 6:
        header = take(packet, 0, IPV6_HEADER_BYTES)
        protocol, offset = header[6], IPV6_HEADER_BYTES
        while protocol in IPV6_EXTENSION_HEADERS:
            protocol, length = unpack(">BB", packet, offset)
            offset += 8 + length * 8
        return Datagram(
            str(ipaddress.IPv6Address(header[8:24])),
            str(ipaddress.IPv6Address(header[24:40])),
            protocol,
            rest(packet, offset),
        )
    return None


def observe_udp(datagram: Datagram, observations: Observations) -> None:
    source_port, destination_port = unpack(">HH", datagram.payload, 0)
    if DNS_PORT in (source_port, destination_port):
        observe_dns(rest(datagram.payload, UDP_HEADER_BYTES), "udp", observations)


def observe_tcp(datagram: Datagram, observations: Observations) -> None:
    source_port, destination_port = unpack(">HH", datagram.payload, 0)
    (offset_and_flags,) = unpack(">H", datagram.payload, 12)
    header_bytes = (offset_and_flags >> 12) * 4
    if header_bytes < TCP_MIN_HEADER_BYTES:
        raise MalformedPacket
    payload = rest(datagram.payload, header_bytes)
    flags = offset_and_flags & 0xFF
    if flags & TCP_SYN:
        if not flags & TCP_ACK:
            observations.add_connection(ConnectionKey(datagram.source, datagram.destination, destination_port))
        return
    if DNS_PORT in (source_port, destination_port):
        if payload:
            observe_dns(rest(payload, DNS_TCP_LENGTH_BYTES), "tcp", observations)
        return
    raw_name = client_hello_server_name(payload)
    if raw_name is None:
        return
    name = observations.accept_name(raw_name)
    if name is not None:
        observations.add_server_name(ServerNameKey(name, datagram.destination, destination_port))


def observe_dns(message: bytes, transport: Literal["udp", "tcp"], observations: Observations) -> None:
    _, flags, questions, answers = unpack(">HHHH", message, 0)
    if questions == 0:
        return
    raw_name, offset = read_name(message, DNS_HEADER_BYTES)
    if raw_name is None:
        raise MalformedPacket
    (qtype,) = unpack(">H", message, offset)
    name = observations.accept_name(raw_name)
    if name is None:
        return
    reply = bool(flags & DNS_RESPONSE_FLAG)
    answer = None
    if reply:
        answer = first_answer_address(message, offset + DNS_QUESTION_TAIL_BYTES, questions - 1, answers)
    observations.add_dns(DnsKey(name, qtype, transport, reply, flags & DNS_RCODE_MASK, answer))


def read_name(message: bytes, offset: int) -> tuple[Optional[str], int]:
    labels: list[str] = []
    while True:
        (length,) = unpack(">B", message, offset)
        if length >= DNS_LABEL_POINTER:
            take(message, offset, 2)
            return None, offset + 2
        if length >= DNS_LABEL_RESERVED:
            raise MalformedPacket
        offset += 1
        if length == 0:
            return ".".join(labels), offset
        labels.append(take(message, offset, length).decode("latin-1"))
        offset += length


def first_answer_address(message: bytes, offset: int, questions_to_skip: int, answers: int) -> Optional[str]:
    try:
        for _ in range(questions_to_skip):
            _, offset = read_name(message, offset)
            offset += DNS_QUESTION_TAIL_BYTES
        for _ in range(answers):
            _, offset = read_name(message, offset)
            record_type, _, _, length = unpack(">HHIH", message, offset)
            data = take(message, offset + DNS_RECORD_FIXED_BYTES, length)
            offset += DNS_RECORD_FIXED_BYTES + length
            if record_type == DNS_TYPE_A and length == 4:
                return str(ipaddress.IPv4Address(data))
            if record_type == DNS_TYPE_AAAA and length == 16:
                return str(ipaddress.IPv6Address(data))
    except MalformedPacket:
        return None
    return None


def client_hello_server_name(payload: bytes) -> Optional[str]:
    if (
        payload[: len(TLS_HANDSHAKE_RECORD_PREFIX)] != TLS_HANDSHAKE_RECORD_PREFIX
        or payload[TLS_HANDSHAKE_TYPE_OFFSET : TLS_HANDSHAKE_TYPE_OFFSET + 1] != TLS_CLIENT_HELLO
    ):
        return None
    after_session_id = skip_vector(payload, TLS_HELLO_FIXED_BYTES, 1)
    after_cipher_suites = skip_vector(payload, after_session_id, 2)
    after_compression_methods = skip_vector(payload, after_cipher_suites, 1)
    (extensions_bytes,) = unpack(">H", payload, after_compression_methods)
    offset = after_compression_methods + 2
    extensions_end = min(offset + extensions_bytes, len(payload))
    while offset + 4 <= extensions_end:
        extension_type, length = unpack(">HH", payload, offset)
        offset += 4
        if extension_type == TLS_SERVER_NAME_EXTENSION:
            return server_name(take(payload, offset, length))
        offset += length
    return None


def skip_vector(data: bytes, offset: int, length_bytes: int) -> int:
    length = int.from_bytes(take(data, offset, length_bytes), "big")
    return offset + length_bytes + length


def server_name(extension: bytes) -> Optional[str]:
    name_type, length = unpack(">BH", extension, TLS_SERVER_NAME_LIST_BYTES)
    if name_type != TLS_HOST_NAME:
        return None
    return take(extension, TLS_SERVER_NAME_LIST_BYTES + TLS_HOST_NAME_HEADER_BYTES, length).decode("latin-1")
