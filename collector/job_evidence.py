"""Build the whole-job evidence report from a packet capture and the workspace files a job changed."""

import argparse
import contextlib
import copy
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, NamedTuple, Optional, TypedDict, Union

from job_recording import JOB_SCOPES, JobScope
from pcap_network import NetworkRecord, ObserverRow, read_pcap
from process_evidence import (
    Guard,
    ProcessDetailsUnavailable,
    ProcessIncident,
    ProcessSources,
    RecordedProcesses,
    process_details,
)
from step_evidence import MAX_CHANGES, Change, FileState, file_state, git

MAX_REPORT_BYTES = 512 * 1024
NO_FILE = "-"
NO_CAPTURE_REASON = "Network recording did not start on this runner."
UNREADABLE_CAPTURE_REASON = "The network capture could not be read."
UNCOMPARABLE_WORKSPACE_REASON = "The workspace could not be compared with its last commit."
NO_PROCESSES_REASON = "Process details were not recorded on this runner."
NO_JOB_NETWORK_REASON = (
    "On a self-hosted runner the network is recorded only together with process details, which are missing."
)
NETWORK_LISTS = ("dns", "tcp_syn", "tls")
PROCESS_LISTS = ("connections", "changes")
UTC = timezone(timedelta(0), "UTC")

ABSENT_MODE = b"000000"
REGULAR_MODE = b"100644"
EXECUTABLE_MODE = b"100755"
SYMLINK_MODE = b"120000"
BLOB_CHUNK_BYTES = 256 * 1024


class MissingEnvironment(Exception):
    pass


class Unavailable(TypedDict):
    status: Literal["unavailable"]
    reason: str


class RecordedNetwork(NetworkRecord):
    status: Literal["recorded"]


class ScopedNetwork(RecordedNetwork):
    scope: JobScope


class RecordedFiles(TypedDict):
    status: Literal["recorded"]
    base: str
    changes: list[Change]
    total: int


class WorkspaceEvidence(NamedTuple):
    report: Union[RecordedFiles, Unavailable]
    root: Optional[Path]


class Recorder(TypedDict):
    version: str
    guard: Guard
    stopped_early: bool


class JobEvidence(TypedDict):
    schema: Literal["zeropath.job-evidence/v1"]
    repository_id: str
    run: str
    attempt: str
    job_id: str
    commit: str
    started_at: str
    finished_at: str
    network: Union[RecordedNetwork, ScopedNetwork, Unavailable]
    files: Union[RecordedFiles, Unavailable]
    processes: Union[RecordedProcesses, Unavailable]
    recorder: Recorder
    incidents: list[ProcessIncident]


class ProcessEvidence(NamedTuple):
    processes: Union[RecordedProcesses, Unavailable]
    guard: Guard
    incidents: list[ProcessIncident]


def required_environment(env: Mapping[str, str], name: str) -> str:
    value = env.get(name)
    if not value:
        raise MissingEnvironment(f"job-report needs the environment variable {name}")
    return value


def iso_timestamp(text: str) -> datetime:
    moment = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    if moment.tzinfo is None:
        raise ValueError("Expected an ISO 8601 time with a UTC offset")
    return moment


def format_timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def optional_path(text: str) -> Optional[Path]:
    return None if text == NO_FILE else Path(text)


def network_evidence(
    capture: Optional[Path], started_at: datetime, finished_at: datetime
) -> Union[RecordedNetwork, Unavailable]:
    if capture is None:
        return Unavailable(status="unavailable", reason=NO_CAPTURE_REASON)
    try:
        record = read_pcap(capture)
    except (OSError, ValueError) as error:
        print(f"Network evidence was not recorded: {error}", file=sys.stderr)
        return Unavailable(status="unavailable", reason=UNREADABLE_CAPTURE_REASON)
    recording = max(timedelta(0), finished_at - started_at) // timedelta(milliseconds=1)
    observer = ObserverRow(duration_ms=recording, gap=record["observer"]["gap"])
    return RecordedNetwork(status="recorded", **dict(record, observer=observer))


def job_network_evidence(
    job_capture: Optional[Path], started_at: datetime, finished_at: datetime, scope: JobScope
) -> Union[ScopedNetwork, Unavailable]:
    if job_capture is None:
        return Unavailable(status="unavailable", reason=NO_JOB_NETWORK_REASON)
    network = network_evidence(job_capture, started_at, finished_at)
    return ScopedNetwork(**network, scope=scope) if network["status"] == "recorded" else network


@contextlib.contextmanager
def committed_blob_hasher(root: Path) -> Iterator[Callable[[bytes], str]]:
    command = ["git", "-C", root, "cat-file", "--batch"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        assert process.stdin is not None and process.stdout is not None
        requests, responses = process.stdin, process.stdout

        def sha256(blob: bytes) -> str:
            requests.write(blob + b"\n")
            requests.flush()
            header = responses.readline().split()
            if len(header) != 3 or header[1] != b"blob":
                raise ValueError("Committed file is missing from the repository")
            digest = hashlib.sha256()
            remaining = int(header[2])
            while remaining:
                chunk = responses.read(min(remaining, BLOB_CHUNK_BYTES))
                if not chunk:
                    raise OSError("Git stopped before sending a committed file")
                digest.update(chunk)
                remaining -= len(chunk)
            responses.read(len(b"\n"))
            return digest.hexdigest()

        yield sha256


def committed_state(mode: bytes, blob: bytes, sha256: Callable[[bytes], str]) -> FileState:
    if mode == ABSENT_MODE:
        return None
    if mode == SYMLINK_MODE:
        return {"kind": "symlink", "sha256": sha256(blob)}
    if mode in (REGULAR_MODE, EXECUTABLE_MODE):
        return {"kind": "file", "executable": mode == EXECUTABLE_MODE, "sha256": sha256(blob)}
    raise ValueError("Unexpected Git tree entry")


def workspace_changes(workspace: Path) -> tuple[Path, RecordedFiles]:
    root = Path(os.fsdecode(git(workspace, "rev-parse", "--show-toplevel").removesuffix(b"\n")))
    base = git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    fields = git(
        root,
        "--no-optional-locks",
        "diff",
        "--raw",
        "-z",
        "--no-abbrev",
        "--no-renames",
        "--ignore-submodules=all",
        base,
    ).split(b"\0")
    entries = list(zip(fields[0::2], fields[1::2]))
    changes = []
    with contextlib.ExitStack() as close:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        close.callback(os.close, root_fd)
        sha256 = close.enter_context(committed_blob_hasher(root))
        for metadata, raw_path in entries[:MAX_CHANGES]:
            old_mode, _, old_blob, _, _ = metadata.removeprefix(b":").split(b" ")
            path = os.fsdecode(raw_path)
            changes.append(
                Change(path=path, before=committed_state(old_mode, old_blob, sha256), after=file_state(root_fd, path))
            )
    return root, RecordedFiles(status="recorded", base=base, changes=changes, total=len(entries))


def files_evidence(workspace: Path) -> WorkspaceEvidence:
    try:
        root, files = workspace_changes(workspace)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Workspace files were not recorded: {error}", file=sys.stderr)
        return WorkspaceEvidence(Unavailable(status="unavailable", reason=UNCOMPARABLE_WORKSPACE_REASON), None)
    return WorkspaceEvidence(files, root)


def tracked_paths(workspace: WorkspaceEvidence) -> dict[str, str]:
    if workspace.root is None or workspace.report["status"] != "recorded":
        return {}
    base = os.path.realpath(workspace.root)
    return {os.path.join(base, change["path"]): change["path"] for change in workspace.report["changes"]}


def processes_evidence(
    sources: ProcessSources, network: Union[RecordedNetwork, ScopedNetwork, Unavailable], workspace: WorkspaceEvidence
) -> ProcessEvidence:
    if sources.sensor_file is None:
        return ProcessEvidence(Unavailable(status="unavailable", reason=NO_PROCESSES_REASON), "unavailable", [])
    recorded = network if network["status"] == "recorded" else None
    try:
        details = process_details(
            sources.sensor_file,
            sources.worker_log,
            recorded["tls"] if recorded else [],
            recorded["dns"] if recorded else [],
            tracked_paths(workspace),
            sources.collector_pid,
            sources.proc_root,
        )
    except ProcessDetailsUnavailable as error:
        print(f"Process details were not recorded: {error.reason}", file=sys.stderr)
        return ProcessEvidence(Unavailable(status="unavailable", reason=error.reason), "unavailable", [])
    return ProcessEvidence(details.processes, details.guard, details.incidents)


def build_report(
    env: Mapping[str, str],
    capture: Optional[Path],
    workspace: Path,
    started_at: datetime,
    finished_at: datetime,
    process_sources: ProcessSources,
    recorder_version: str,
    stopped_early: bool,
    job_scope: Optional[JobScope] = None,
) -> JobEvidence:
    if job_scope is None:
        network = network_evidence(capture, started_at, finished_at)
    else:
        network = job_network_evidence(capture, started_at, finished_at, job_scope)
    workspace_files = files_evidence(workspace)
    processes = processes_evidence(process_sources, network, workspace_files)
    return JobEvidence(
        schema="zeropath.job-evidence/v1",
        repository_id=required_environment(env, "GITHUB_REPOSITORY_ID"),
        run=required_environment(env, "GITHUB_RUN_ID"),
        attempt=required_environment(env, "GITHUB_RUN_ATTEMPT"),
        job_id=required_environment(env, "ZEROPATH_JOB_ID"),
        commit=required_environment(env, "GITHUB_SHA"),
        started_at=format_timestamp(started_at),
        finished_at=format_timestamp(finished_at),
        network=network,
        files=workspace_files.report,
        processes=processes.processes,
        recorder=Recorder(version=recorder_version, guard=processes.guard, stopped_early=stopped_early),
        incidents=processes.incidents,
    )


def encode(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode()


def drop_tail(rows: list, excess: int) -> list:
    dropped = []
    while rows and excess > 0:
        row = rows.pop()
        excess -= len(encode(row)) + 1
        dropped.append(row)
    return dropped


def trim_network(network: RecordedNetwork, excess: int) -> bool:
    lists = [network[name] for name in NETWORK_LISTS if network[name]]
    if not lists:
        return False
    dropped = drop_tail(max(lists, key=lambda rows: len(encode(rows))), excess)
    network["omitted"] += sum(row["count"] for row in dropped)
    return True


def trim_files(files: RecordedFiles, excess: int) -> bool:
    if not files["changes"]:
        return False
    drop_tail(files["changes"], excess)
    return True


def trim_processes(processes: RecordedProcesses, excess: int) -> bool:
    for name in PROCESS_LISTS:
        if processes[name]:
            processes["omitted"] += len(drop_tail(processes[name], excess))
            return True
    return False


def render_report(report: JobEvidence) -> bytes:
    report = copy.deepcopy(report)
    encoded = encode(report)
    while len(encoded) > MAX_REPORT_BYTES:
        excess = len(encoded) - MAX_REPORT_BYTES
        processes, network, files = report["processes"], report["network"], report["files"]
        trimmed = (
            (processes["status"] == "recorded" and trim_processes(processes, excess))
            or (network["status"] == "recorded" and trim_network(network, excess))
            or (files["status"] == "recorded" and trim_files(files, excess))
        )
        if not trimmed:
            raise ValueError("The job report exceeds its size limit with no rows left to drop")
        encoded = encode(report)
    return encoded


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=optional_path, required=True, help="Job-long pcap file, or - when absent")
    parser.add_argument("--workspace", type=Path, required=True, help="Checkout whose tracked files are compared")
    parser.add_argument("--started-at", type=iso_timestamp, required=True, help="ISO 8601 time the job began recording")
    parser.add_argument("--processes", type=optional_path, default=NO_FILE, help="Process sensor JSON file, or -")
    parser.add_argument("--worker-log", type=optional_path, default=NO_FILE, help="Runner worker log file, or -")
    parser.add_argument(
        "--scope",
        choices=JOB_SCOPES,
        help="What job-recording kept in the capture; leave out when the capture holds the whole machine",
    )
    parser.add_argument("--recorder-version", required=True, help="Version of the step that recorded the job")
    parser.add_argument("--stopped-early", action="store_true", help="The recorder was gone before the job ended")
    parser.add_argument("--output", type=Path, required=True, help="JSON file to write")
    args = parser.parse_args()
    sources = ProcessSources(args.processes, args.worker_log, os.getpid(), Path("/proc"))
    try:
        report = build_report(
            os.environ,
            args.capture,
            args.workspace,
            args.started_at,
            datetime.now(UTC),
            sources,
            args.recorder_version,
            args.stopped_early,
            args.scope,
        )
    except MissingEnvironment as error:
        parser.exit(1, f"{error}\n")
    args.output.write_bytes(render_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
