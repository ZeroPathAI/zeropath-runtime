"""Join the process sensor file with the network capture, the changed files and the runner log."""

import ipaddress
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Literal, NamedTuple, Optional, TypedDict

from pcap_network import DnsRow, ServerNameRow
from step_evidence import MAX_CHANGES

SENSOR_SCHEMA = "zeropath.job-process/v1"
Guard = Literal["alert", "stop", "unavailable"]
GUARDS = ("alert", "stop", "unavailable")
MAX_INCIDENT_ROWS = 64
INCIDENT_KINDS = {
    "memory_read": "runner_memory_read",
    "reverse_shell": "reverse_shell",
    "attacker": "known_attacker",
}
MAX_SENSOR_BYTES = 32 * 1024 * 1024
MAX_CHAIN_LABELS = 8
LEFT_OUT_LABEL = "\u2026"
KEPT_TAIL_LABELS = MAX_CHAIN_LABELS - 2
MAX_LABEL_CHARS = 96
MAX_STEP_NAME_CHARS = 256
MAX_CONNECTION_ROWS = 512
MAX_CHANGE_ROWS = MAX_CHANGES
INTERPRETERS = frozenset({"node", "python3", "python", "ruby", "perl", "bash", "sh", "dash"})
WORKER_PROGRAM = "Runner.Worker"
CONTAINER_SHIM_PREFIX = "containerd-shim"
CONTAINER_LABEL = "container"
RUNNER_STEP_DIRECTORY = "/_temp/"

ARGUMENT_PATTERN = re.compile(r"[A-Za-z0-9_@./+-]{1,64}")
SUBCOMMAND_PATTERN = re.compile(r"[a-z][a-z-]{0,23}")
LONG_TOKEN_CHARS = 24
HEX_PATTERN = re.compile(r"[A-Fa-f0-9]+")
TOKEN_ALPHABET_PATTERN = re.compile(r"[A-Za-z0-9+_-]+")
CREDENTIAL_PREFIX_PATTERN = re.compile(r"(ghp_|gho_|ghs_|github_pat_|npm_|AKIA|xox[a-z]-|sk-)")

LOG_LINE_PATTERN = re.compile(r"\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}Z \w+ [^\]]*\] (.*)")
PROCESS_START_PATTERN = re.compile(r"Process started with process id (\d+), waiting for process exit\.")
STEP_NAME_OPENING = "DisplayName='"
STEP_ANNOUNCEMENT = "Processing step: "
STEP_START_MESSAGE = "Starting the step."

SENSOR_UNREADABLE_REASON = "The process details file could not be read."
SENSOR_INVALID_REASON = "The process details file was not in the expected format."
WORKER_MISSING_REASON = "The runner worker process was not found."
LOG_UNREADABLE_NOTE = "The runner log could not be read, so steps are not named."


class ProcessDetailsUnavailable(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class SensorProcess(TypedDict):
    pid: int
    parent: Optional[int]
    at: int
    exe: str
    args: list[str]


class SensorConnection(TypedDict):
    process: int
    address: str
    port: int
    sources: list[int]


class SensorWrite(TypedDict):
    process: int
    path: str


class SensorIncident(TypedDict):
    kind: Literal["memory_read", "reverse_shell", "attacker"]
    process: int
    target: Optional[str]
    refused: bool
    count: int


class SensorFile(TypedDict):
    lost: int
    files: bool
    guard: Guard
    processes: list[SensorProcess]
    connections: list[SensorConnection]
    writes: list[SensorWrite]
    incidents: list[SensorIncident]


class ProcessConnection(TypedDict):
    destination: str
    port: int
    name: Optional[str]
    step: Optional[str]
    chain: list[str]
    count: int


class ProcessChange(TypedDict):
    path: str
    step: Optional[str]
    chain: list[str]


class ProcessIncident(TypedDict):
    kind: Literal["runner_memory_read", "reverse_shell", "known_attacker"]
    target: Optional[str]
    step: Optional[str]
    chain: list[str]
    refused: bool
    count: int


class RecordedProcesses(TypedDict):
    status: Literal["recorded"]
    files: bool
    connections: list[ProcessConnection]
    changes: list[ProcessChange]
    omitted: int


class ProcessDetails(NamedTuple):
    processes: RecordedProcesses
    guard: Guard
    incidents: list[ProcessIncident]


class ProcessSources(NamedTuple):
    sensor_file: Optional[Path]
    worker_log: Optional[Path]
    collector_pid: int
    proc_root: Path


class Chain(NamedTuple):
    labels: list[str]
    direct_child: Optional[int]


class NetworkNames(NamedTuple):
    tls: Mapping[tuple[str, int], frozenset[str]]
    dns: Mapping[str, frozenset[str]]


def looks_like_credential(argument: str) -> bool:
    if CREDENTIAL_PREFIX_PATTERN.match(argument):
        return True
    if len(argument) < LONG_TOKEN_CHARS or "/" in argument or "." in argument:
        return False
    if HEX_PATTERN.fullmatch(argument):
        return True
    return bool(
        TOKEN_ALPHABET_PATTERN.fullmatch(argument)
        and any(character.isdigit() for character in argument)
        and any(character.isalpha() for character in argument)
    )


def allowed_argument(argument: str) -> bool:
    return (
        bool(ARGUMENT_PATTERN.fullmatch(argument))
        and not argument.startswith("-")
        and not looks_like_credential(argument)
    )


def first_subcommand(arguments: Sequence[str]) -> Optional[str]:
    for argument in arguments:
        if argument.startswith("-"):
            return None
        if SUBCOMMAND_PATTERN.fullmatch(argument) and not looks_like_credential(argument):
            return argument
    return None


def with_argument(head: str, argument: Optional[str]) -> str:
    return head if argument is None else f"{head} {argument}"


def program_name(exe: str) -> str:
    return exe.rsplit("/", 1)[-1]


def script_label(program: str, arguments: Sequence[str]) -> str:
    script = arguments[0] if arguments else ""
    if not script or not allowed_argument(script) or RUNNER_STEP_DIRECTORY in script:
        return program
    if not script.startswith("/"):
        return f"{program} {script}"
    name = program_name(script)
    if not allowed_argument(name):
        return program
    return with_argument(name, first_subcommand(arguments[1:]))


def cut_to_utf16_units(text: str, limit: int) -> str:
    return text.encode("utf-16-le")[: 2 * limit].decode("utf-16-le", "ignore")


def program_label(exe: str, args: Sequence[str]) -> str:
    program = program_name(exe)
    arguments = args[1:]
    if program in INTERPRETERS:
        label = script_label(program, arguments)
    else:
        label = with_argument(program, first_subcommand(arguments))
    return cut_to_utf16_units(label, MAX_LABEL_CHARS)


def without_repeats(labels: Sequence[str]) -> list[str]:
    distinct: list[str] = []
    for label in labels:
        if not distinct or distinct[-1] != label:
            distinct.append(label)
    return distinct


def shortened(labels: list[str]) -> list[str]:
    if len(labels) <= MAX_CHAIN_LABELS:
        return labels
    return [labels[0], LEFT_OUT_LABEL, *labels[-KEPT_TAIL_LABELS:]]


def is_container_shim(process: SensorProcess) -> bool:
    return program_name(process["exe"]).startswith(CONTAINER_SHIM_PREFIX)


def chain_for(
    processes: Sequence[SensorProcess], labels: Sequence[str], index: int, worker: Optional[int]
) -> Optional[Chain]:
    below: list[int] = []
    cursor: Optional[int] = index
    while cursor is not None:
        if cursor == worker:
            return Chain(shortened(without_repeats([labels[i] for i in reversed(below)])), below[-1]) if below else None
        if is_container_shim(processes[cursor]):
            if not below:
                return None
            inside = without_repeats([labels[i] for i in reversed(below)])
            return Chain(shortened([CONTAINER_LABEL, *inside]), None)
        below.append(cursor)
        cursor = processes[cursor]["parent"]
    return None


def connection_name(destination: str, port: int, names: NetworkNames) -> Optional[str]:
    served = names.tls.get((destination, port))
    if served is None:
        served = names.dns.get(destination, frozenset())
    return next(iter(served)) if len(served) == 1 else None


def canonical_address(text: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def network_names(tls: Sequence[ServerNameRow], dns: Sequence[DnsRow]) -> NetworkNames:
    served: dict[tuple[str, int], set[str]] = {}
    answered: dict[str, set[str]] = {}
    for row in tls:
        if (address := canonical_address(row["destination"])) is not None:
            served.setdefault((address, row["port"]), set()).add(row["name"])
    for row in dns:
        if row["answer"] is not None and (address := canonical_address(row["answer"])) is not None:
            answered.setdefault(address, set()).add(row["name"])
    return NetworkNames(
        tls={key: frozenset(value) for key, value in served.items()},
        dns={key: frozenset(value) for key, value in answered.items()},
    )


def is_count(value: object) -> bool:
    return type(value) is int and value >= 0


def sensor_process(value: object, total: int) -> SensorProcess:
    if not isinstance(value, dict) or set(value) != {"pid", "parent", "at", "exe", "args"}:
        raise ValueError("process")
    parent = value["parent"]
    args = value["args"]
    if not (
        is_count(value["pid"])
        and is_count(value["at"])
        and (parent is None or (is_count(parent) and parent < total))
        and isinstance(value["exe"], str)
        and value["exe"]
        and isinstance(args, list)
        and all(isinstance(argument, str) for argument in args)
    ):
        raise ValueError("process")
    return SensorProcess(pid=value["pid"], parent=parent, at=value["at"], exe=value["exe"], args=list(args))


def is_port(value: object) -> bool:
    return type(value) is int and 0 <= value <= 65535


def sensor_connection(value: object, total: int) -> SensorConnection:
    if not isinstance(value, dict) or set(value) != {"process", "address", "port", "sources"}:
        raise ValueError("connection")
    address = value["address"]
    sources = value["sources"]
    if not (
        is_count(value["process"])
        and value["process"] < total
        and isinstance(address, str)
        and (canonical := canonical_address(address)) is not None
        and is_port(value["port"])
        and isinstance(sources, list)
        and sources
        and all(is_port(source) for source in sources)
    ):
        raise ValueError("connection")
    return SensorConnection(process=value["process"], address=canonical, port=value["port"], sources=list(sources))


def sensor_write(value: object, total: int) -> SensorWrite:
    if not isinstance(value, dict) or set(value) != {"process", "path"}:
        raise ValueError("write")
    if not (is_count(value["process"]) and value["process"] < total and isinstance(value["path"], str)):
        raise ValueError("write")
    return SensorWrite(process=value["process"], path=value["path"])


def sensor_incident(value: object, total: int) -> SensorIncident:
    if not isinstance(value, dict) or set(value) != {"kind", "process", "target", "refused", "count"}:
        raise ValueError("incident")
    if not (
        value["kind"] in INCIDENT_KINDS
        and is_count(value["process"])
        and value["process"] < total
        and (value["target"] is None or isinstance(value["target"], str))
        and type(value["refused"]) is bool
        and is_count(value["count"])
        and value["count"] > 0
    ):
        raise ValueError("incident")
    return SensorIncident(
        kind=value["kind"],
        process=value["process"],
        target=value["target"],
        refused=value["refused"],
        count=value["count"],
    )


def require_acyclic(processes: Sequence[SensorProcess]) -> None:
    settled = [False] * len(processes)
    for start in range(len(processes)):
        walked: list[int] = []
        cursor: Optional[int] = start
        while cursor is not None and not settled[cursor]:
            if cursor in walked:
                raise ValueError("cycle")
            walked.append(cursor)
            cursor = processes[cursor]["parent"]
        for index in walked:
            settled[index] = True


def validated_sensor(data: object) -> SensorFile:
    keys = {"schema", "lost", "files", "processes", "connections", "writes"}
    guarded_keys = keys | {"guard", "incidents"}
    if not isinstance(data, dict) or set(data) not in (keys, guarded_keys) or data["schema"] != SENSOR_SCHEMA:
        raise ValueError("schema")
    guard = data.get("guard", "unavailable")
    incidents = data.get("incidents", [])
    if guard not in GUARDS or not isinstance(incidents, list) or len(incidents) > MAX_INCIDENT_ROWS:
        raise ValueError("guard")
    if not is_count(data["lost"]) or type(data["files"]) is not bool:
        raise ValueError("header")
    for name in ("processes", "connections", "writes"):
        if not isinstance(data[name], list):
            raise ValueError(name)
    total = len(data["processes"])
    processes = [sensor_process(item, total) for item in data["processes"]]
    require_acyclic(processes)
    return SensorFile(
        lost=data["lost"],
        files=data["files"],
        processes=processes,
        connections=[sensor_connection(item, total) for item in data["connections"]],
        writes=[sensor_write(item, total) for item in data["writes"]],
        guard=guard,
        incidents=[sensor_incident(item, total) for item in incidents],
    )


def read_limited(path: Path) -> bytes:
    with path.open("rb") as stream:
        contents = stream.read(MAX_SENSOR_BYTES + 1)
    if len(contents) > MAX_SENSOR_BYTES:
        raise OSError("too large")
    return contents


def read_sensor_file(path: Path) -> SensorFile:
    try:
        contents = read_limited(path)
    except OSError:
        raise ProcessDetailsUnavailable(SENSOR_UNREADABLE_REASON) from None
    try:
        return validated_sensor(json.loads(contents))
    except (ValueError, RecursionError):
        raise ProcessDetailsUnavailable(SENSOR_INVALID_REASON) from None


def parent_pid(proc_root: Path, pid: int) -> int:
    fields = (proc_root / str(pid) / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()
    return int(fields[1])


def runner_worker_pid(collector_pid: int, proc_root: Path) -> int:
    pid = collector_pid
    try:
        while pid > 1:
            if program_name(os.readlink(proc_root / str(pid) / "exe")) == WORKER_PROGRAM:
                return pid
            pid = parent_pid(proc_root, pid)
    except (OSError, ValueError, IndexError):
        pass
    raise ProcessDetailsUnavailable(WORKER_MISSING_REASON)


def worker_index(processes: Sequence[SensorProcess], worker_pid: int) -> Optional[int]:
    matches = [
        index
        for index, process in enumerate(processes)
        if process["pid"] == worker_pid and program_name(process["exe"]) == WORKER_PROGRAM
    ]
    if len(matches) > 1:
        raise ProcessDetailsUnavailable(WORKER_MISSING_REASON)
    return matches[0] if matches else None


def announced_step_name(message: str) -> Optional[str]:
    if STEP_NAME_OPENING not in message:
        return None
    after_opening = message.split(STEP_NAME_OPENING, 1)[1]
    name = after_opening[: max(0, after_opening.rfind("'"))].replace("\0", "")
    return cut_to_utf16_units(name, MAX_STEP_NAME_CHARS) or None


def parse_steps(log: str) -> dict[int, Optional[str]]:
    steps: dict[int, Optional[str]] = {}
    announced: Optional[str] = None
    running: Optional[str] = None
    for line in log.splitlines():
        if (match := LOG_LINE_PATTERN.fullmatch(line)) is None:
            continue
        message = match[1]
        if message.startswith(STEP_ANNOUNCEMENT):
            announced, running = announced_step_name(message), None
        elif message == STEP_START_MESSAGE:
            running = announced
        elif running is not None and (started := PROCESS_START_PATTERN.fullmatch(message)):
            pid = int(started[1])
            steps[pid] = running if steps.get(pid, running) == running else None
    return steps


def read_steps(worker_log: Optional[Path]) -> dict[int, Optional[str]]:
    if worker_log is None:
        return {}
    try:
        return parse_steps(read_limited(worker_log).decode(errors="replace"))
    except OSError:
        print(LOG_UNREADABLE_NOTE, file=sys.stderr)
        return {}


def recorded_processes(
    sensor: SensorFile,
    steps: Mapping[int, Optional[str]],
    names: NetworkNames,
    tracked_paths: Mapping[str, str],
    worker: Optional[int],
) -> ProcessDetails:
    processes = sensor["processes"]
    labels = [program_label(process["exe"], process["args"]) for process in processes]
    chains: dict[int, Optional[Chain]] = {}

    def located(index: int) -> Optional[tuple[Chain, Optional[str]]]:
        if index not in chains:
            chains[index] = chain_for(processes, labels, index, worker)
        chain = chains[index]
        if chain is None:
            return None
        if chain.direct_child is None:
            return chain, None
        return chain, steps.get(processes[chain.direct_child]["pid"])

    rows: dict[tuple, ProcessConnection] = {}
    for connection in sensor["connections"]:
        if (place := located(connection["process"])) is None:
            continue
        chain, step = place
        name = connection_name(connection["address"], connection["port"], names)
        key = (connection["address"], connection["port"], name, step, tuple(chain.labels))
        if key in rows:
            rows[key]["count"] += len(connection["sources"])
        else:
            rows[key] = ProcessConnection(
                destination=connection["address"],
                port=connection["port"],
                name=name,
                step=step,
                chain=chain.labels,
                count=len(connection["sources"]),
            )
    connections = list(rows.values())

    last_writer = {os.path.normpath(write["path"]): write["process"] for write in sensor["writes"]}
    changes: list[ProcessChange] = []
    if sensor["files"]:
        for absolute, relative in tracked_paths.items():
            if (writer := last_writer.get(absolute)) is None or (place := located(writer)) is None:
                continue
            changes.append(ProcessChange(path=relative, step=place[1], chain=place[0].labels))

    incidents = []
    for incident in sensor["incidents"]:
        place = located(incident["process"])
        chain, step = place if place is not None else (Chain([labels[incident["process"]]], None), None)
        incidents.append(
            ProcessIncident(
                kind=INCIDENT_KINDS[incident["kind"]],
                target=incident["target"],
                step=step,
                chain=chain.labels,
                refused=incident["refused"],
                count=incident["count"],
            )
        )

    omitted = sensor["lost"]
    omitted += max(0, len(connections) - MAX_CONNECTION_ROWS) + max(0, len(changes) - MAX_CHANGE_ROWS)
    recorded = RecordedProcesses(
        status="recorded",
        files=sensor["files"],
        connections=connections[:MAX_CONNECTION_ROWS],
        changes=changes[:MAX_CHANGE_ROWS],
        omitted=omitted,
    )
    return ProcessDetails(recorded, sensor["guard"], incidents)


def process_details(
    sensor_file: Path,
    worker_log: Optional[Path],
    tls: Sequence[ServerNameRow],
    dns: Sequence[DnsRow],
    tracked_paths: Mapping[str, str],
    collector_pid: int,
    proc_root: Path,
) -> ProcessDetails:
    sensor = read_sensor_file(sensor_file)
    worker_pid = runner_worker_pid(collector_pid, proc_root)
    worker = worker_index(sensor["processes"], worker_pid)
    return recorded_processes(sensor, read_steps(worker_log), network_names(tls, dns), tracked_paths, worker)
