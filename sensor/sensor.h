#ifndef ZP_SENSOR_H
#define ZP_SENSOR_H
#include <linux/types.h>

#define COMM_CAPTURE 16
#define ARGS_CAPTURE 256
#define EXE_CAPTURE 512
#define PATH_CAPTURE 512
#define ADDRESS_BYTES 16
#define WORKSPACE_CAPTURE 256
#define RING_BUFFER_BYTES (16 * 1024 * 1024)

enum event_kind { EVENT_EXEC = 1, EVENT_CONNECT = 2, EVENT_WRITE = 3 };

struct event_header {
    __u64 start_ns;
    __u64 parent_start_ns;
    __u32 kind;
    __u32 pid;
    __u32 parent_pid;
    char comm[COMM_CAPTURE];
};

struct exec_event {
    struct event_header head;
    __u32 exe_length;
    __u32 exe_fits;
    __u32 args_total;
    __u32 args_length;
    char exe[EXE_CAPTURE];
    char args[ARGS_CAPTURE];
};

struct connect_event {
    struct event_header head;
    __u32 family;
    __u32 port;
    __u32 source_port;
    __u32 ipv4_address;
    __u32 ipv6_address[ADDRESS_BYTES / 4];
};

struct write_event {
    struct event_header head;
    __u32 path_length;
    char path[PATH_CAPTURE];
};

struct workspace_filter {
    __u32 length;
    char path[WORKSPACE_CAPTURE];
};
#endif
