# Third-party code in the sensor

`zeropath-sensor` is one statically linked executable. It contains the two BPF objects compiled from
`sensor.bpf.c` and `guard.bpf.c` and these libraries, taken from the Ubuntu 24.04 packages named below.

| Library | Package | License |
| --- | --- | --- |
| libbpf | libbpf-dev | LGPL-2.1 or BSD-2-Clause |
| libelf (elfutils) | libelf-dev | LGPL-3+ or GPL-2+ |
| zlib | zlib1g-dev | Zlib |
| zstd | libzstd-dev | BSD-3-Clause or GPL-2 |
| GNU C library | libc6-dev | LGPL-2.1+ |

The BPF programs declare the GPL license because the kernel requires it for the helpers they call.
The sensor uses the Linux UAPI headers from `linux-libc-dev` (GPL-2 with the Linux syscall note) and
no `vmlinux.h`. It declares the few kernel structures it reads in `sensor.bpf.c`, `guard.bpf.c` and `recording.bpf.h`, and libbpf CO-RE
relocates them against the running kernel's BTF.

## Rebuilding from source

`build.sh OUTPUT_FILE` rebuilds the executable from the files in this directory. It needs `clang`,
`llvm`, `libbpf-dev`, `linux-libc-dev`, `libelf-dev`, `zlib1g-dev` and `libzstd-dev` on Ubuntu 24.04.
Anyone can replace a library or relink the executable by running it against their own copy of these
packages, which keeps the LGPL obligations of the statically linked libraries satisfiable.

## Why the build is shaped this way

- Hooks are BTF-only (`tp_btf`, `fentry`, `fmod_ret`) or sit on the root cgroup (`sockops`, `cgroup_skb`,
  `cgroup/connect*`, `cgroup/sendmsg*`). The
  `sched_process_fork` tracepoint is refused on kernel 7.0 because its record layout changed, and
  `sys_enter_execve` also reports failed PATH lookups and missed starts on ubuntu-26.04.
  `sched_process_exec` reports successful starts only.
- Connections are read when the kernel sends the first packet, because the source port is known only
  then. The source port tells two programs apart that use one address and port.
- One 16 MiB ring buffer lets the sensor read every 50 ms without waking the job on each event.
  Events that do not fit are counted as `lost`, never dropped silently.
- Writes are filtered to the workspace inside the kernel program so builds that open many files
  outside the workspace add no ring buffer traffic.
- Processes are keyed by pid and start time, so a reused pid never inherits an earlier chain.
- The guard (`guard.bpf.c`) is a second object loaded after the recording programs. A runner that cannot
  load it still records, and the report says `"guard": "unavailable"`.
