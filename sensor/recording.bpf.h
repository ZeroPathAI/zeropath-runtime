#ifndef ZP_RECORDING_BPF_H
#define ZP_RECORDING_BPF_H
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "sensor.h"

struct mm_struct___min {
    unsigned long arg_start;
    unsigned long arg_end;
} __attribute__((preserve_access_index));

struct task_struct___min {
    int tgid;
    unsigned long long start_boottime;
    struct task_struct___min *group_leader;
    struct task_struct___min *real_parent;
    struct mm_struct___min *mm;
    char comm[COMM_CAPTURE];
} __attribute__((preserve_access_index));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RING_BUFFER_BYTES);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} lost_events SEC(".maps");

static __always_inline void count_lost_event(void) {
    __u32 zero = 0;
    __u64 *lost = bpf_map_lookup_elem(&lost_events, &zero);
    if (lost) __sync_fetch_and_add(lost, 1);
}

static __always_inline void describe_process(struct event_header *head, __u32 kind,
                                             struct task_struct___min *task) {
    struct task_struct___min *leader = BPF_CORE_READ(task, group_leader);
    struct task_struct___min *parent = BPF_CORE_READ(leader, real_parent);
    struct task_struct___min *parent_leader = BPF_CORE_READ(parent, group_leader);
    head->kind = kind;
    head->pid = BPF_CORE_READ(leader, tgid);
    head->start_ns = BPF_CORE_READ(leader, start_boottime);
    head->parent_pid = BPF_CORE_READ(parent, tgid);
    head->parent_start_ns = BPF_CORE_READ(parent_leader, start_boottime);
    BPF_CORE_READ_STR_INTO(&head->comm, task, comm);
}
#endif
