#include <linux/bpf.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "sensor.h"
#include "recording.bpf.h"

#define PTRACE_MODE_ATTACH 0x02
#define S_IFMT 0170000
#define S_IFSOCK 0140000
#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_UDP 17
#define DNS_PORT 53
#define UDP_HEADER_BYTES 8
#define DNS_HEADER_BYTES 12
#define DNS_LABEL_LIMIT 63
#define DNS_NAME_LIMIT 253
#define DNS_QUESTION_BYTES 255
#define PERMISSION_DENIED (-1)
#define ALLOW_SOCKET 1
#define REFUSE_SOCKET 0
#define ALLOW_PACKET 1
#define DROP_PACKET 0
#define CONTINUE_WALK 0
#define STOP_WALK 1

struct files_struct___min;
struct inode___min;
struct sock___min;

struct fdtable___min {
    unsigned int max_fds;
    struct file___min **fd;
} __attribute__((preserve_access_index));

struct files_struct___min {
    struct fdtable___min *fdt;
} __attribute__((preserve_access_index));

struct inode___min {
    unsigned short i_mode;
} __attribute__((preserve_access_index));

struct in6_addr___min {
    __u8 s6_addr[ADDRESS_BYTES];
} __attribute__((preserve_access_index));

struct sock_common___min {
    __be32 skc_daddr;
    __be16 skc_dport;
    unsigned short skc_family;
    struct in6_addr___min skc_v6_daddr;
} __attribute__((preserve_access_index));

struct sock___min {
    struct sock_common___min __sk_common;
} __attribute__((preserve_access_index));

struct socket___min {
    struct sock___min *sk;
} __attribute__((preserve_access_index));

struct file___min {
    struct inode___min *f_inode;
    void *private_data;
} __attribute__((preserve_access_index));

struct task_struct___shell {
    struct files_struct___min *files;
    char comm[COMM_CAPTURE];
} __attribute__((preserve_access_index));

struct address_key {
    __u8 bytes[ADDRESS_BYTES];
};

struct dns_scratch {
    __u8 question[DNS_QUESTION_BYTES + 1];
    char name[NAME_KEY_BYTES];
    struct name_key key;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} stop_mode SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u8);
} runner_workers SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, GUARD_ENTRY_LIMIT);
    __type(key, struct name_key);
    __type(value, struct name_entry);
} attacker_names SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, GUARD_ENTRY_LIMIT);
    __type(key, struct address_key);
    __type(value, __u8);
} attacker_addresses SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct dns_scratch);
} dns_work SEC(".maps");

static __always_inline bool is_refusing(void) {
    __u32 zero = 0;
    __u32 *stops = bpf_map_lookup_elem(&stop_mode, &zero);
    return stops && *stops;
}

static __always_inline struct incident_event *reserve_incident(__u32 incident, bool refused,
                                                               struct task_struct___min *task) {
    struct incident_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        count_lost_event();
        return NULL;
    }
    __builtin_memset(event, 0, sizeof(*event));
    describe_process(&event->head, EVENT_INCIDENT, task);
    event->incident = incident;
    event->refused = refused;
    return event;
}

static __always_inline struct task_struct___min *current_task(void) {
    return (struct task_struct___min *)bpf_get_current_task_btf();
}

SEC("fmod_ret/security_ptrace_access_check")
int BPF_PROG(guard_runner_memory, struct task_struct___min *child, unsigned int mode, int earlier_result) {
    if (earlier_result || !(mode & PTRACE_MODE_ATTACH)) return earlier_result;
    __u32 pid = BPF_CORE_READ(child, tgid);
    if (!bpf_map_lookup_elem(&runner_workers, &pid)) return 0;
    bool refused = is_refusing();
    struct incident_event *event = reserve_incident(INCIDENT_MEMORY_READ, refused, current_task());
    if (event) bpf_ringbuf_submit(event, BPF_RB_NO_WAKEUP);
    return refused ? PERMISSION_DENIED : 0;
}

static __always_inline bool is_shell(const char *comm) {
    return __builtin_memcmp(comm, "sh", 3) == 0 || __builtin_memcmp(comm, "dash", 5) == 0 ||
           __builtin_memcmp(comm, "bash", 5) == 0 || __builtin_memcmp(comm, "zsh", 4) == 0;
}

static __always_inline struct sock___min *standard_input_socket(struct task_struct___shell *task) {
    struct files_struct___min *files = BPF_CORE_READ(task, files);
    struct fdtable___min *table = BPF_CORE_READ(files, fdt);
    struct file___min **descriptors = BPF_CORE_READ(table, fd);
    struct file___min *input;
    if (!BPF_CORE_READ(table, max_fds) || bpf_probe_read_kernel(&input, sizeof(input), descriptors)) return NULL;
    struct inode___min *inode = BPF_CORE_READ(input, f_inode);
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT) != S_IFSOCK) return NULL;
    struct socket___min *socket = BPF_CORE_READ(input, private_data);
    return BPF_CORE_READ(socket, sk);
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(guard_shell_input, struct task_struct___min *task) {
    struct task_struct___shell *shell = (struct task_struct___shell *)task;
    char comm[COMM_CAPTURE];
    BPF_CORE_READ_STR_INTO(&comm, shell, comm);
    if (!is_shell(comm)) return 0;
    struct sock___min *peer = standard_input_socket(shell);
    if (!peer) return 0;
    __u32 family = BPF_CORE_READ(peer, __sk_common.skc_family);
    if (family != AF_INET && family != AF_INET6) return 0;
    struct incident_event *event = reserve_incident(INCIDENT_REVERSE_SHELL, false, task);
    if (!event) return 0;
    event->family = family;
    event->port = bpf_ntohs(BPF_CORE_READ(peer, __sk_common.skc_dport));
    if (family == AF_INET) {
        __be32 address = BPF_CORE_READ(peer, __sk_common.skc_daddr);
        __builtin_memcpy(event->address, &address, sizeof(address));
    } else {
        bpf_core_read(event->address, ADDRESS_BYTES, &peer->__sk_common.skc_v6_daddr);
    }
    bpf_ringbuf_submit(event, BPF_RB_NO_WAKEUP);
    return 0;
}

static __always_inline int guard_destination(__u32 family, __u32 port, const struct address_key *listed) {
    if (!bpf_map_lookup_elem(&attacker_addresses, listed)) return ALLOW_SOCKET;
    bool refused = is_refusing();
    struct incident_event *event = reserve_incident(INCIDENT_ATTACKER, refused, current_task());
    if (event) {
        event->family = family;
        event->port = port;
        if (family == AF_INET) __builtin_memcpy(event->address, &listed->bytes[IPV4_MAPPED_PREFIX_BYTES], 4);
        else __builtin_memcpy(event->address, listed->bytes, ADDRESS_BYTES);
        bpf_ringbuf_submit(event, BPF_RB_NO_WAKEUP);
    }
    return refused ? REFUSE_SOCKET : ALLOW_SOCKET;
}

static __always_inline int guard_destination4(const struct bpf_sock_addr *ctx) {
    struct address_key listed = {.bytes = IPV4_MAPPED_PREFIX};
    __u32 address = ctx->user_ip4;
    __builtin_memcpy(&listed.bytes[IPV4_MAPPED_PREFIX_BYTES], &address, sizeof(address));
    return guard_destination(AF_INET, bpf_ntohs(ctx->user_port), &listed);
}

static __always_inline int guard_destination6(const struct bpf_sock_addr *ctx) {
    struct address_key listed;
    __builtin_memcpy(listed.bytes, ctx->user_ip6, ADDRESS_BYTES);
    return guard_destination(AF_INET6, bpf_ntohs(ctx->user_port), &listed);
}

SEC("cgroup/connect4")
int guard_connect4(struct bpf_sock_addr *ctx) { return guard_destination4(ctx); }

SEC("cgroup/connect6")
int guard_connect6(struct bpf_sock_addr *ctx) { return guard_destination6(ctx); }

SEC("cgroup/sendmsg4")
int guard_sendmsg4(struct bpf_sock_addr *ctx) { return guard_destination4(ctx); }

SEC("cgroup/sendmsg6")
int guard_sendmsg6(struct bpf_sock_addr *ctx) { return guard_destination6(ctx); }

struct question_walk {
    struct dns_scratch *scratch;
    __u32 available;
    __u32 label_left;
    __u32 length;
    bool complete;
    bool malformed;
};

static long read_question_byte(__u32 index, struct question_walk *walk) {
    __u8 byte = walk->scratch->question[index & DNS_QUESTION_BYTES];
    if (index >= walk->available) {
        walk->malformed = true;
        return STOP_WALK;
    }
    if (walk->label_left > 0) {
        if (walk->length >= DNS_NAME_LIMIT) {
            walk->malformed = true;
            return STOP_WALK;
        }
        if (byte <= ' ' || byte > '~') byte = '?';
        walk->scratch->name[walk->length++ & (NAME_KEY_BYTES - 1)] =
            byte >= 'A' && byte <= 'Z' ? byte + 'a' - 'A' : byte;
        walk->label_left--;
        return CONTINUE_WALK;
    }
    if (byte == 0) {
        walk->complete = true;
        return STOP_WALK;
    }
    if (byte > DNS_LABEL_LIMIT || (walk->length && walk->length >= DNS_NAME_LIMIT)) {
        walk->malformed = true;
        return STOP_WALK;
    }
    if (walk->length) walk->scratch->name[walk->length++ & (NAME_KEY_BYTES - 1)] = '.';
    walk->label_left = byte;
    return CONTINUE_WALK;
}

static __always_inline __u32 question_name(struct dns_scratch *scratch, __u32 available) {
    struct question_walk walk = {.scratch = scratch, .available = available};
    bpf_loop(DNS_QUESTION_BYTES, read_question_byte, &walk, 0);
    return walk.complete ? walk.length : 0;
}

static __always_inline void reverse_into_key(struct dns_scratch *scratch, __u32 length) {
    for (__u32 i = 0; i < DNS_NAME_LIMIT; i++) {
        if (i >= length) break;
        scratch->key.name[i & (NAME_KEY_BYTES - 1)] = scratch->name[(length - 1 - i) & (NAME_KEY_BYTES - 1)];
    }
    scratch->key.name[length & (NAME_KEY_BYTES - 1)] = '.';
    scratch->key.prefixlen = (length + 1) * 8;
}

static __always_inline __u32 query_offset(struct __sk_buff *skb) {
    __u8 first, protocol;
    __u32 udp_offset;
    __be16 destination_port;
    if (bpf_skb_load_bytes(skb, 0, &first, sizeof(first))) return 0;
    if ((first >> 4) == 4) {
        udp_offset = (first & 0xf) * 4;
        if (bpf_skb_load_bytes(skb, 9, &protocol, sizeof(protocol))) return 0;
    } else if ((first >> 4) == 6) {
        udp_offset = 40;
        if (bpf_skb_load_bytes(skb, 6, &protocol, sizeof(protocol))) return 0;
    } else {
        return 0;
    }
    if (protocol != IPPROTO_UDP) return 0;
    if (bpf_skb_load_bytes(skb, udp_offset + 2, &destination_port, sizeof(destination_port))) return 0;
    return destination_port == bpf_htons(DNS_PORT) ? udp_offset + UDP_HEADER_BYTES + DNS_HEADER_BYTES : 0;
}

SEC("cgroup_skb/egress")
int guard_dns_query(struct __sk_buff *skb) {
    __u32 zero = 0;
    struct dns_scratch *scratch = bpf_map_lookup_elem(&dns_work, &zero);
    __u32 offset = query_offset(skb);
    if (!scratch || !offset || skb->len <= offset) return ALLOW_PACKET;
    __u32 available = skb->len - offset;
    barrier_var(available);
    if (!available) return ALLOW_PACKET;
    if (available > DNS_QUESTION_BYTES) available = DNS_QUESTION_BYTES;
    if (bpf_skb_load_bytes(skb, offset, scratch->question, available)) return ALLOW_PACKET;
    __u32 length = question_name(scratch, available);
    if (!length) return ALLOW_PACKET;
    reverse_into_key(scratch, length);
    struct name_entry *entry = bpf_map_lookup_elem(&attacker_names, &scratch->key);
    if (!entry || (entry->entry_is_exact && entry->key_length != length + 1)) return ALLOW_PACKET;
    bool refused = is_refusing();
    struct incident_event *event = reserve_incident(INCIDENT_ATTACKER, refused, current_task());
    if (event) {
        event->name_length = length;
        bpf_probe_read_kernel(event->name, length & (NAME_KEY_BYTES - 1), scratch->name);
        bpf_ringbuf_submit(event, BPF_RB_NO_WAKEUP);
    }
    return refused ? DROP_PACKET : ALLOW_PACKET;
}

char LICENSE[] SEC("license") = "GPL";
