#include <linux/bpf.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "sensor.h"

#define FMODE_WRITE 0x2
#define SOCKET_EVENT_HANDLED 1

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

struct linux_binprm___min {
    const char *filename;
} __attribute__((preserve_access_index));

struct path___min {
    void *mnt;
    void *dentry;
} __attribute__((preserve_access_index));

struct file___min {
    unsigned int f_mode;
    struct path___min f_path;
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

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct workspace_filter);
} workspace SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, char[PATH_CAPTURE]);
} opened_path SEC(".maps");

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

static __always_inline void capture_arguments(struct exec_event *event, struct task_struct___min *task) {
    struct mm_struct___min *mm = BPF_CORE_READ(task, mm);
    unsigned long begin = BPF_CORE_READ(mm, arg_start);
    unsigned long end = BPF_CORE_READ(mm, arg_end);
    unsigned long total = end > begin ? end - begin : 0;
    __u32 captured = total > ARGS_CAPTURE ? ARGS_CAPTURE : total;
    if (captured > ARGS_CAPTURE) captured = ARGS_CAPTURE;
    if (captured && bpf_probe_read_user(event->args, captured, (void *)begin)) captured = 0;
    event->args_total = total > 0xffffffffUL ? 0xffffffffU : total;
    event->args_length = captured;
}

static __always_inline void capture_executable(struct exec_event *event, struct linux_binprm___min *bprm) {
    const char *filename = BPF_CORE_READ(bprm, filename);
    long length = bpf_probe_read_kernel_str(event->exe, sizeof(event->exe), filename);
    event->exe_length = length > 0 ? length : 0;
    event->exe_fits = length > 0 && length < EXE_CAPTURE;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(record_exec, struct task_struct___min *task, int old_pid, struct linux_binprm___min *bprm) {
    struct exec_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        count_lost_event();
        return 0;
    }
    describe_process(&event->head, EVENT_EXEC, task);
    capture_executable(event, bprm);
    capture_arguments(event, task);
    bpf_ringbuf_submit(event, BPF_RB_NO_WAKEUP);
    return 0;
}

SEC("sockops")
int record_connect(struct bpf_sock_ops *ctx) {
    if (ctx->op != BPF_SOCK_OPS_TCP_CONNECT_CB) return SOCKET_EVENT_HANDLED;
    struct connect_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        count_lost_event();
        return SOCKET_EVENT_HANDLED;
    }
    describe_process(&event->head, EVENT_CONNECT, (struct task_struct___min *)bpf_get_current_task_btf());
    event->family = ctx->family;
    event->port = bpf_ntohl(ctx->remote_port);
    event->source_port = ctx->local_port;
    event->ipv4_address = ctx->remote_ip4;
    event->ipv6_address[0] = ctx->remote_ip6[0];
    event->ipv6_address[1] = ctx->remote_ip6[1];
    event->ipv6_address[2] = ctx->remote_ip6[2];
    event->ipv6_address[3] = ctx->remote_ip6[3];
    bpf_ringbuf_submit(event, BPF_RB_NO_WAKEUP);
    return SOCKET_EVENT_HANDLED;
}

static __always_inline bool is_tracked_workspace_path(const char *path) {
    __u32 zero = 0;
    struct workspace_filter *filter = bpf_map_lookup_elem(&workspace, &zero);
    if (!filter) return false;
    __u32 length = filter->length;
    barrier_var(length);
    if (length == 0 || length >= WORKSPACE_CAPTURE) return false;
    for (__u32 i = 0; i < WORKSPACE_CAPTURE - 1; i++) {
        if (i >= length) break;
        if (path[i & (PATH_CAPTURE - 1)] != filter->path[i & (WORKSPACE_CAPTURE - 1)]) return false;
    }
    return path[length & (WORKSPACE_CAPTURE - 1)] == '/';
}

SEC("fentry/security_file_open")
int BPF_PROG(record_write_open, struct file___min *file) {
    if (!(BPF_CORE_READ(file, f_mode) & FMODE_WRITE)) return 0;
    __u32 zero = 0;
    char *path = bpf_map_lookup_elem(&opened_path, &zero);
    if (!path) return 0;
    long length = bpf_d_path((struct path *)&file->f_path, path, PATH_CAPTURE);
    if (length <= 0 || length > PATH_CAPTURE) {
        count_lost_event();
        return 0;
    }
    if (!is_tracked_workspace_path(path)) return 0;
    struct write_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        count_lost_event();
        return 0;
    }
    describe_process(&event->head, EVENT_WRITE, (struct task_struct___min *)bpf_get_current_task_btf());
    event->path_length = length;
    bpf_probe_read_kernel(event->path, sizeof(event->path), path);
    bpf_ringbuf_submit(event, BPF_RB_NO_WAKEUP);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
