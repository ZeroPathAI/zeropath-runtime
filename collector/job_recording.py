"""Keep one job's part of a recording that root made of a whole self-hosted runner machine."""

import argparse
import ipaddress
import json
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Literal, NamedTuple, Optional

from pcap_network import Flow, write_job_capture
from process_evidence import (
    SENSOR_SCHEMA,
    SensorConnection,
    SensorFile,
    SensorProcess,
    SensorWrite,
    is_container_shim,
    read_sensor_file,
    worker_index,
)

JobScope = Literal["job", "job-and-containers"]
JOB_SCOPES: tuple[JobScope, ...] = ("job", "job-and-containers")


class JobTraffic(NamedTuple):
    flows: frozenset[Flow]
    private_addresses: frozenset[str]


def job_lineage(
    processes: Sequence[SensorProcess], index: int, worker: Optional[int], scope: JobScope
) -> Optional[list[int]]:
    if worker is None:
        return None
    lineage = [index]
    while (parent := processes[lineage[-1]]["parent"]) is not None:
        lineage.append(parent)
        if parent == worker:
            return lineage
        if is_container_shim(processes[parent]):
            started_during_job = processes[parent]["at"] >= processes[worker]["at"]
            return lineage if scope == "job-and-containers" and started_during_job else None
    return None


def job_processes(sensor: SensorFile, worker: Optional[int], scope: JobScope) -> SensorFile:
    processes = sensor["processes"]
    active = {row["process"] for row in (*sensor["connections"], *sensor["writes"])}
    lineages = {index: job_lineage(processes, index, worker, scope) for index in active}
    kept = sorted({member for lineage in lineages.values() if lineage is not None for member in lineage})
    position: dict[Optional[int], int] = {index: new_index for new_index, index in enumerate(kept)}
    return SensorFile(
        lost=sensor["lost"],
        files=sensor["files"],
        processes=[
            SensorProcess(
                pid=processes[index]["pid"],
                parent=position.get(processes[index]["parent"]),
                at=processes[index]["at"],
                exe=processes[index]["exe"],
                args=processes[index]["args"],
            )
            for index in kept
        ],
        connections=[
            SensorConnection(
                process=position[row["process"]], address=row["address"], port=row["port"], sources=row["sources"]
            )
            for row in sensor["connections"]
            if lineages[row["process"]] is not None
        ],
        writes=[
            SensorWrite(process=position[row["process"]], path=row["path"])
            for row in sensor["writes"]
            if lineages[row["process"]] is not None
        ],
    )


def address_on_the_wire(text: str) -> str:
    address = ipaddress.ip_address(text)
    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    return str(mapped or address)


def flow_counts(sensor: SensorFile) -> "Counter[Flow]":
    return Counter(
        Flow(address_on_the_wire(row["address"]), row["port"], source)
        for row in sensor["connections"]
        for source in row["sources"]
    )


def job_traffic(machine: SensorFile, job: SensorFile, scope: JobScope) -> JobTraffic:
    own = flow_counts(job)
    used_outside_the_job = flow_counts(machine) - own
    flows = frozenset(own).difference(used_outside_the_job)
    if scope == "job":
        return JobTraffic(flows, frozenset())
    shared_addresses = {flow.destination for flow in used_outside_the_job}
    return JobTraffic(flows, frozenset(flow.destination for flow in flows) - shared_addresses)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--machine-capture", type=Path, required=True, help="Pcap file of the whole machine")
    parser.add_argument("--machine-processes", type=Path, required=True, help="Sensor JSON file of the whole machine")
    parser.add_argument("--worker-pid", type=int, required=True, help="Process id of the job's Runner.Worker")
    parser.add_argument("--scope", choices=JOB_SCOPES, required=True, help="Whether the job's containers are kept")
    parser.add_argument("--capture", type=Path, required=True, help="Pcap file to write for the job")
    parser.add_argument("--processes", type=Path, required=True, help="Sensor JSON file to write for the job")
    args = parser.parse_args()
    machine = read_sensor_file(args.machine_processes)
    job = job_processes(machine, worker_index(machine["processes"], args.worker_pid), args.scope)
    traffic = job_traffic(machine, job, args.scope)
    write_job_capture(args.machine_capture, args.capture, traffic.flows, traffic.private_addresses)
    args.processes.write_text(json.dumps({"schema": SENSOR_SCHEMA, **job}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
