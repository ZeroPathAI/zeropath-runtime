#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "sensor.h"

__asm__(".section .rodata\n.balign 8\n.global sensor_bpf_object\nsensor_bpf_object:\n"
        ".incbin \"" SENSOR_BPF_OBJECT "\"\n.global sensor_bpf_object_end\nsensor_bpf_object_end:\n"
        ".byte 0\n.previous\n");
extern const char sensor_bpf_object[], sensor_bpf_object_end[];

__asm__(".section .rodata\n.balign 8\n.global guard_bpf_object\nguard_bpf_object:\n"
        ".incbin \"" GUARD_BPF_OBJECT "\"\n.global guard_bpf_object_end\nguard_bpf_object_end:\n"
        ".byte 0\n.previous\n");
extern const char guard_bpf_object[], guard_bpf_object_end[];

#define PROCESS_LIMIT 65536
#define PROCESS_SLOTS (PROCESS_LIMIT * 2)
#define CONNECTION_LIMIT 1024
#define SOURCE_LIMIT 65536
#define WRITE_LIMIT 4096
#define WRITE_SLOTS (WRITE_LIMIT * 2)
#define INCIDENT_LIMIT 64
#define GUARD_FILE_LIMIT (4 * 1024 * 1024)
#define GUARD_PROGRAMS 7
#define HOST_NAME_LIMIT 253
#define HOST_LABEL_LIMIT 63
#define PARENT_WALK_LIMIT 64
#define STAT_BUFFER_BYTES 4096
#define POLL_INTERVAL_NS 50000000L
#define SHOWN_ARGUMENTS 2
#define SUBCOMMAND_LENGTH 24
#define PLAIN_ARGUMENT_LENGTH 64
#define PLAIN_ARGUMENT_CHARACTERS "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@./+-"
#define TOKEN_LENGTH 24
#define SCHEMA "zeropath.job-process/v1"
#define WORKER_PROGRAM "Runner.Worker"

struct process {
    int pid;
    unsigned long long start_ticks;
    unsigned long long start_unix_ms;
    int parent;
    char *exe;
    char *args;
    unsigned args_length;
    bool referenced;
};

struct destination {
    bool ipv4;
    unsigned char address[ADDRESS_BYTES];
    unsigned port;
};

struct connection {
    int process;
    struct destination destination;
};

struct source {
    int connection;
    unsigned short port;
};

struct written_path {
    char *path;
    int process;
};

struct incident {
    unsigned kind;
    int process;
    char *target;
    bool refused;
    unsigned long long count;
};

enum guard_mode { GUARD_UNAVAILABLE, GUARD_ALERT, GUARD_STOP };

struct guard {
    struct bpf_object *object;
    struct bpf_link *links[GUARD_PROGRAMS];
    int link_count;
    enum guard_mode mode;
};

struct proc_stat {
    int ppid;
    unsigned long long start_ticks;
    char comm[COMM_CAPTURE];
};

enum proc_result { PROC_OK, PROC_GONE, PROC_UNREADABLE };

static struct process processes[PROCESS_LIMIT];
static int process_slots[PROCESS_SLOTS];
static int process_count;
static struct connection connections[CONNECTION_LIMIT];
static int connection_count;
static struct source sources[SOURCE_LIMIT];
static int source_count;
static struct written_path written_paths[WRITE_LIMIT];
static int written_slots[WRITE_SLOTS];
static int written_count;
static struct incident incidents[INCIDENT_LIMIT];
static int incident_count;
static unsigned long long lost_count;
static char workspace_path[WORKSPACE_CAPTURE];
static size_t workspace_length;
static long long boot_to_unix_ns;
static unsigned long long ns_per_tick;
static volatile sig_atomic_t stop_requested;

static void die(const char *message) {
    fprintf(stderr, "%s\n", message);
    exit(EXIT_FAILURE);
}

static void die_with_reason(const char *message, int error) {
    fprintf(stderr, "%s: %s\n", message, strerror(error));
    exit(EXIT_FAILURE);
}

static void request_stop(int signal_number) {
    (void)signal_number;
    stop_requested = 1;
}

static int forward_libbpf_messages(enum libbpf_print_level level, const char *format, va_list args) {
    (void)level;
    if (!getenv("ZEROPATH_SENSOR_DEBUG")) return 0;
    return vfprintf(stderr, format, args);
}

static unsigned long long clock_ns(clockid_t clock) {
    struct timespec now;
    if (clock_gettime(clock, &now)) die_with_reason("Cannot read the clock", errno);
    return (unsigned long long)now.tv_sec * 1000000000ULL + now.tv_nsec;
}

static void calibrate_clocks(void) {
    long long boot = clock_ns(CLOCK_BOOTTIME);
    long long real = clock_ns(CLOCK_REALTIME);
    long ticks_per_second = sysconf(_SC_CLK_TCK);
    if (ticks_per_second <= 0) die("Cannot read the clock tick rate");
    boot_to_unix_ns = real - boot;
    ns_per_tick = 1000000000ULL / ticks_per_second;
}

static unsigned long long ticks_of(unsigned long long start_ns) { return start_ns / ns_per_tick; }

static unsigned long long unix_ms_of(unsigned long long start_ns) {
    return (start_ns + boot_to_unix_ns) / 1000000ULL;
}

static char *copy_bytes(const void *bytes, size_t length) {
    char *copy = malloc(length + 1);
    if (!copy) die("Out of memory");
    if (length) memcpy(copy, bytes, length);
    copy[length] = 0;
    return copy;
}

static char *copy_text(const char *text, size_t limit) { return copy_bytes(text, strnlen(text, limit)); }

static unsigned process_slot_for(int pid, unsigned long long start_ticks) {
    unsigned long long mixed = (unsigned long long)(unsigned)pid * 0x9E3779B97F4A7C15ULL;
    mixed ^= start_ticks * 0xC2B2AE3D27D4EB4FULL;
    mixed ^= mixed >> 32;
    return mixed & (PROCESS_SLOTS - 1);
}

static int find_process(int pid, unsigned long long start_ticks) {
    for (unsigned slot = process_slot_for(pid, start_ticks);; slot = (slot + 1) & (PROCESS_SLOTS - 1)) {
        int index = process_slots[slot];
        if (index < 0) return -1;
        if (processes[index].pid == pid && processes[index].start_ticks == start_ticks) return index;
    }
}

static int add_process(int pid, unsigned long long start_ns, int parent, char *exe, char *args,
                       unsigned args_length) {
    if (process_count == PROCESS_LIMIT) {
        free(exe);
        free(args);
        lost_count++;
        return -1;
    }
    unsigned long long start_ticks = ticks_of(start_ns);
    unsigned slot = process_slot_for(pid, start_ticks);
    while (process_slots[slot] >= 0) slot = (slot + 1) & (PROCESS_SLOTS - 1);
    int index = process_count++;
    processes[index] = (struct process){.pid = pid,
                                        .start_ticks = start_ticks,
                                        .start_unix_ms = unix_ms_of(start_ns),
                                        .parent = parent,
                                        .exe = exe,
                                        .args = args,
                                        .args_length = args_length};
    process_slots[slot] = index;
    return index;
}

static void replace_program(struct process *process, char *exe, char *args, unsigned args_length) {
    free(process->exe);
    free(process->args);
    process->exe = exe;
    process->args = args;
    process->args_length = args_length;
}

static unsigned whole_arguments_length(const char *args, unsigned captured, unsigned total) {
    if (total <= captured) return captured;
    while (captured > 0 && args[captured - 1] != '\0') captured--;
    return captured;
}

static enum proc_result read_proc_stat(int pid, struct proc_stat *stat) {
    char path[64], text[STAT_BUFFER_BYTES];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT || errno == ESRCH ? PROC_GONE : PROC_UNREADABLE;
    ssize_t length = read(fd, text, sizeof(text) - 1);
    int error = errno;
    close(fd);
    if (length < 0) return error == ESRCH ? PROC_GONE : PROC_UNREADABLE;
    text[length] = 0;
    char *name_start = strchr(text, '(');
    char *name_end = strrchr(text, ')');
    if (!name_start || !name_end || name_end < name_start) return PROC_UNREADABLE;
    size_t name_length = name_end - name_start - 1;
    if (name_length >= COMM_CAPTURE) name_length = COMM_CAPTURE - 1;
    memcpy(stat->comm, name_start + 1, name_length);
    stat->comm[name_length] = 0;
    if (sscanf(name_end + 1, " %*c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %*u %*u %*d %*d %*d %*d %*d %*d %llu",
               &stat->ppid, &stat->start_ticks) != 2)
        return PROC_UNREADABLE;
    return PROC_OK;
}

static char *read_proc_executable(int pid, const char *fallback) {
    char path[64], target[PATH_MAX];
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    ssize_t length = readlink(path, target, sizeof(target) - 1);
    if (length <= 0) return copy_text(fallback, COMM_CAPTURE);
    return copy_bytes(target, length);
}

static char *read_proc_arguments(int pid, unsigned *length) {
    char path[64], text[ARGS_CAPTURE + 1];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t read_length = fd < 0 ? 0 : read(fd, text, sizeof(text));
    if (fd >= 0) close(fd);
    if (read_length < 0) read_length = 0;
    unsigned captured = read_length > ARGS_CAPTURE ? ARGS_CAPTURE : read_length;
    *length = whole_arguments_length(text, captured, read_length);
    return copy_bytes(text, *length);
}

static int seed_process(int pid, int depth) {
    struct proc_stat stat;
    enum proc_result result = read_proc_stat(pid, &stat);
    if (result == PROC_UNREADABLE) lost_count++;
    if (result != PROC_OK) return -1;
    int existing = find_process(pid, stat.start_ticks);
    if (existing >= 0) return existing;
    int parent = -1;
    if (stat.ppid > 0 && depth < PARENT_WALK_LIMIT) {
        parent = seed_process(stat.ppid, depth + 1);
        if (parent >= 0 && processes[parent].start_ticks > stat.start_ticks) parent = -1;
    }
    unsigned args_length;
    char *args = read_proc_arguments(pid, &args_length);
    return add_process(pid, stat.start_ticks * ns_per_tick, parent, read_proc_executable(pid, stat.comm), args,
                       args_length);
}

static void seed_running_processes(void) {
    DIR *proc = opendir("/proc");
    if (!proc) die_with_reason("Cannot list running processes", errno);
    struct dirent *entry;
    while ((entry = readdir(proc))) {
        char *end;
        long pid = strtol(entry->d_name, &end, 10);
        if (*end || pid <= 0 || pid > INT_MAX) continue;
        seed_process(pid, 0);
    }
    closedir(proc);
}

static int resolve_parent(const struct event_header *head) {
    if (head->parent_pid == 0 || head->parent_start_ns == 0) return -1;
    unsigned long long ticks = ticks_of(head->parent_start_ns);
    int index = find_process(head->parent_pid, ticks);
    if (index >= 0) return index;
    index = seed_process(head->parent_pid, 0);
    return index >= 0 && processes[index].start_ticks == ticks ? index : -1;
}

static int inherit_program_of_parent(const struct event_header *head, int parent) {
    char *exe = parent >= 0 ? copy_text(processes[parent].exe, PATH_MAX) : copy_text(head->comm, COMM_CAPTURE);
    unsigned args_length = parent >= 0 ? processes[parent].args_length : 0;
    char *args = copy_bytes(parent >= 0 ? processes[parent].args : "", args_length);
    return add_process(head->pid, head->start_ns, parent, exe, args, args_length);
}

static bool has_identifiable_start(const struct event_header *head) {
    if (head->pid != 0 && head->start_ns != 0) return true;
    lost_count++;
    return false;
}

static int process_of_event(const struct event_header *head) {
    if (!has_identifiable_start(head)) return -1;
    int index = find_process(head->pid, ticks_of(head->start_ns));
    if (index >= 0) return index;
    return inherit_program_of_parent(head, resolve_parent(head));
}

static void handle_exec(const struct exec_event *event) {
    const struct event_header *head = &event->head;
    if (!has_identifiable_start(head)) return;
    bool path_known = event->exe_fits && event->exe_length > 1;
    char *exe = path_known ? copy_text(event->exe, EXE_CAPTURE) : copy_text(head->comm, COMM_CAPTURE);
    unsigned captured = event->args_length > ARGS_CAPTURE ? ARGS_CAPTURE : event->args_length;
    unsigned args_length = whole_arguments_length(event->args, captured, event->args_total);
    char *args = copy_bytes(event->args, args_length);
    int index = find_process(head->pid, ticks_of(head->start_ns));
    if (index >= 0) {
        replace_program(&processes[index], exe, args, args_length);
        return;
    }
    add_process(head->pid, head->start_ns, resolve_parent(head), exe, args, args_length);
}

static bool all_zero(const unsigned char *bytes, size_t length) {
    for (size_t i = 0; i < length; i++)
        if (bytes[i]) return false;
    return true;
}

static struct destination destination_of_family(unsigned family, const void *ipv4_address, const void *ipv6_address,
                                                unsigned port) {
    struct destination destination = {.ipv4 = family == AF_INET, .port = port};
    static const unsigned char mapped_prefix[IPV4_MAPPED_PREFIX_BYTES] = IPV4_MAPPED_PREFIX;
    if (destination.ipv4) {
        memcpy(destination.address, ipv4_address, 4);
    } else if (memcmp(ipv6_address, mapped_prefix, sizeof(mapped_prefix)) == 0) {
        destination.ipv4 = true;
        memcpy(destination.address, (const unsigned char *)ipv6_address + sizeof(mapped_prefix), 4);
    } else {
        memcpy(destination.address, ipv6_address, ADDRESS_BYTES);
    }
    return destination;
}

static struct destination destination_of(const struct connect_event *event) {
    return destination_of_family(event->family, &event->ipv4_address, event->ipv6_address, event->port);
}

static bool is_loopback_or_unspecified(const struct destination *destination) {
    if (destination->ipv4) return destination->address[0] == 127 || all_zero(destination->address, 4);
    return all_zero(destination->address, ADDRESS_BYTES) ||
           (all_zero(destination->address, ADDRESS_BYTES - 1) && destination->address[ADDRESS_BYTES - 1] == 1);
}

static bool same_destination(const struct destination *a, const struct destination *b) {
    return a->ipv4 == b->ipv4 && a->port == b->port && memcmp(a->address, b->address, ADDRESS_BYTES) == 0;
}

static int connection_to(int process, const struct destination *destination) {
    for (int i = 0; i < connection_count; i++)
        if (connections[i].process == process && same_destination(&connections[i].destination, destination)) return i;
    if (connection_count == CONNECTION_LIMIT) return -1;
    connections[connection_count] = (struct connection){process, *destination};
    return connection_count++;
}

static void handle_connect(const struct connect_event *event) {
    struct destination destination = destination_of(event);
    if (is_loopback_or_unspecified(&destination)) return;
    int process = process_of_event(&event->head);
    if (process < 0) return;
    int connection = source_count < SOURCE_LIMIT ? connection_to(process, &destination) : -1;
    if (connection < 0) lost_count++;
    else sources[source_count++] = (struct source){connection, event->source_port};
}

static bool has_ignored_directory(const char *relative_path) {
    for (const char *segment = relative_path; segment;) {
        const char *slash = strchr(segment, '/');
        if (!slash) return false;
        size_t length = slash - segment;
        if ((length == 12 && memcmp(segment, "node_modules", 12) == 0) ||
            (length == 4 && memcmp(segment, ".git", 4) == 0))
            return true;
        segment = slash + 1;
    }
    return false;
}

static bool is_tracked_write(const char *path) {
    if (strncmp(path, workspace_path, workspace_length) != 0 || path[workspace_length] != '/') return false;
    return !has_ignored_directory(path + workspace_length + 1);
}

static unsigned written_slot_for(const char *path) {
    unsigned long long hash = 1469598103934665603ULL;
    for (const unsigned char *c = (const unsigned char *)path; *c; c++) hash = (hash ^ *c) * 1099511628211ULL;
    return (hash ^ (hash >> 32)) & (WRITE_SLOTS - 1);
}

static void record_write(const char *path, int process) {
    unsigned slot = written_slot_for(path);
    for (; written_slots[slot] >= 0; slot = (slot + 1) & (WRITE_SLOTS - 1)) {
        struct written_path *known = &written_paths[written_slots[slot]];
        if (strcmp(known->path, path) == 0) {
            known->process = process;
            return;
        }
    }
    if (written_count == WRITE_LIMIT) {
        lost_count++;
        return;
    }
    written_slots[slot] = written_count;
    written_paths[written_count++] = (struct written_path){copy_text(path, PATH_CAPTURE), process};
}

static void handle_write(const struct write_event *event) {
    size_t length = strnlen(event->path, PATH_CAPTURE);
    if (length == PATH_CAPTURE || !is_tracked_write(event->path)) return;
    int process = process_of_event(&event->head);
    if (process >= 0) record_write(event->path, process);
}

static char *format_address(const struct destination *destination) {
    char address[INET6_ADDRSTRLEN];
    if (!inet_ntop(destination->ipv4 ? AF_INET : AF_INET6, destination->address, address, sizeof(address)))
        die_with_reason("Cannot format an address", errno);
    return copy_text(address, sizeof(address));
}

static char *format_address_and_port(const struct destination *destination) {
    char *address = format_address(destination);
    char *text = malloc(strlen(address) + 10);
    if (!text) die("Out of memory");
    sprintf(text, destination->ipv4 ? "%s:%u" : "[%s]:%u", address, destination->port);
    free(address);
    return text;
}

static char *target_of_incident(const struct incident_event *event, const struct destination *peer) {
    switch (event->incident) {
    case INCIDENT_MEMORY_READ:
        return NULL;
    case INCIDENT_REVERSE_SHELL:
        return format_address_and_port(peer);
    default:
        return event->name_length ? copy_bytes(event->name, event->name_length) : format_address(peer);
    }
}

static void count_incident(unsigned kind, int process, char *target, bool refused) {
    for (int i = 0; i < incident_count; i++) {
        struct incident *known = &incidents[i];
        bool same_target = known->target && target ? strcmp(known->target, target) == 0 : known->target == target;
        if (known->kind == kind && known->process == process && known->refused == refused && same_target) {
            known->count++;
            free(target);
            return;
        }
    }
    if (incident_count == INCIDENT_LIMIT) {
        free(target);
        lost_count++;
        return;
    }
    incidents[incident_count++] = (struct incident){kind, process, target, refused, 1};
}

static void handle_incident(const struct incident_event *event) {
    bool known_kind = event->incident >= INCIDENT_MEMORY_READ && event->incident <= INCIDENT_ATTACKER;
    if (!known_kind || event->name_length >= NAME_KEY_BYTES) {
        lost_count++;
        return;
    }
    struct destination peer = destination_of_family(event->family, event->address, event->address, event->port);
    if (event->incident == INCIDENT_REVERSE_SHELL && is_loopback_or_unspecified(&peer)) return;
    int process = process_of_event(&event->head);
    if (process < 0) {
        lost_count++;
        return;
    }
    count_incident(event->incident, process, target_of_incident(event, &peer), event->refused);
}

static int handle_event(void *context, void *data, size_t size) {
    (void)context;
    const struct event_header *head = data;
    if (size < sizeof(*head)) {
        lost_count++;
    } else if (head->kind == EVENT_EXEC && size == sizeof(struct exec_event)) {
        handle_exec(data);
    } else if (head->kind == EVENT_CONNECT && size == sizeof(struct connect_event)) {
        handle_connect(data);
    } else if (head->kind == EVENT_WRITE && size == sizeof(struct write_event)) {
        handle_write(data);
    } else if (head->kind == EVENT_INCIDENT && size == sizeof(struct incident_event)) {
        handle_incident(data);
    } else {
        lost_count++;
    }
    return 0;
}

static size_t utf8_sequence_length(const unsigned char *text, size_t remaining) {
    unsigned char first = text[0];
    size_t length = first >= 0xF0 ? 4 : first >= 0xE0 ? 3 : 2;
    if (first < 0xC2 || first > 0xF4 || remaining < length) return 0;
    unsigned char second_low = 0x80, second_high = 0xBF;
    if (first == 0xE0) second_low = 0xA0;
    if (first == 0xED) second_high = 0x9F;
    if (first == 0xF0) second_low = 0x90;
    if (first == 0xF4) second_high = 0x8F;
    if (text[1] < second_low || text[1] > second_high) return 0;
    for (size_t i = 2; i < length; i++)
        if ((text[i] & 0xC0) != 0x80) return 0;
    return length;
}

static void write_json_text(FILE *out, const unsigned char *text, size_t length) {
    fputc('"', out);
    for (size_t i = 0; i < length; i++) {
        unsigned char c = text[i];
        if (c == '"' || c == '\\') {
            fprintf(out, "\\%c", c);
        } else if (c < 0x20) {
            fprintf(out, "\\u%04x", c);
        } else if (c < 0x80) {
            fputc(c, out);
        } else {
            size_t sequence = utf8_sequence_length(text + i, length - i);
            if (sequence) {
                fwrite(text + i, 1, sequence, out);
                i += sequence - 1;
            } else {
                fputs("\xEF\xBF\xBD", out);
            }
        }
    }
    fputc('"', out);
}

static bool has_credential_prefix(const char *argument) {
    static const char *const prefixes[] = {"ghp_", "gho_", "ghs_", "github_pat_", "npm_", "AKIA", "sk-"};
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++)
        if (!strncmp(argument, prefixes[i], strlen(prefixes[i]))) return true;
    return !strncmp(argument, "xox", 3) && islower((unsigned char)argument[3]) && argument[4] == '-';
}

static bool is_token_shaped(const char *argument, size_t length) {
    if (length < TOKEN_LENGTH || strpbrk(argument, "/.")) return false;
    bool hexadecimal = true, letter = false, digit = false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = argument[i];
        hexadecimal = hexadecimal && isxdigit(c);
        letter = letter || isalpha(c);
        digit = digit || isdigit(c);
    }
    return hexadecimal || (letter && digit && !strchr(argument, '@'));
}

static bool is_plain_argument(const char *argument, size_t length) {
    return length > 0 && length <= PLAIN_ARGUMENT_LENGTH && strspn(argument, PLAIN_ARGUMENT_CHARACTERS) == length &&
           !has_credential_prefix(argument) && !is_token_shaped(argument, length);
}

static bool is_subcommand(const char *argument, size_t length) {
    return length > 0 && length <= SUBCOMMAND_LENGTH && islower((unsigned char)argument[0]) &&
           strspn(argument, "abcdefghijklmnopqrstuvwxyz-") == length && !has_credential_prefix(argument);
}

static bool is_script_path(const char *argument, size_t length) {
    return strpbrk(argument, "/.") && is_plain_argument(argument, length);
}

static void write_json_arguments(FILE *out, const struct process *process) {
    fputs(process->args_length ? "[\"\"" : "[", out);
    unsigned offset = strnlen(process->args, process->args_length) + 1;
    unsigned position = 1, shown = 0;
    bool option = false;
    for (; offset < process->args_length && shown < SHOWN_ARGUMENTS && !option; position++) {
        char argument[PLAIN_ARGUMENT_LENGTH + 2] = "";
        size_t length = strnlen(process->args + offset, process->args_length - offset);
        memcpy(argument, process->args + offset, length < sizeof(argument) - 1 ? length : sizeof(argument) - 1);
        option = argument[0] == '-';
        if (is_subcommand(argument, length) || (position == 1 && is_script_path(argument, length))) {
            fprintf(out, ",\"%s\"", argument);
            shown++;
        } else {
            fputs(option ? ",\"-\"" : ",\"?\"", out);
        }
        offset += length + 1;
    }
    fputc(']', out);
}

static void mark_with_ancestors(int index) {
    for (; index >= 0 && !processes[index].referenced; index = processes[index].parent)
        processes[index].referenced = true;
}

static bool is_job_worker(const struct process *process) {
    const char *slash = strrchr(process->exe, '/');
    return !strcmp(slash ? slash + 1 : process->exe, WORKER_PROGRAM);
}

static int *number_referenced_processes(void) {
    for (int i = 0; i < process_count; i++)
        if (is_job_worker(&processes[i])) mark_with_ancestors(i);
    for (int i = 0; i < connection_count; i++) mark_with_ancestors(connections[i].process);
    for (int i = 0; i < written_count; i++) mark_with_ancestors(written_paths[i].process);
    for (int i = 0; i < incident_count; i++) mark_with_ancestors(incidents[i].process);
    int *numbers = malloc(sizeof(int) * (process_count ? process_count : 1));
    if (!numbers) die("Out of memory");
    int next = 0;
    for (int i = 0; i < process_count; i++) numbers[i] = processes[i].referenced ? next++ : -1;
    return numbers;
}

static void write_json_processes(FILE *out, const int *numbers) {
    bool first = true;
    for (int i = 0; i < process_count; i++) {
        const struct process *process = &processes[i];
        if (numbers[i] < 0) continue;
        fprintf(out, "%s{\"pid\":%d,\"parent\":", first ? "" : ",", process->pid);
        if (process->parent >= 0) fprintf(out, "%d", numbers[process->parent]);
        else fputs("null", out);
        fprintf(out, ",\"at\":%llu,\"exe\":", process->start_unix_ms);
        write_json_text(out, (const unsigned char *)process->exe, strlen(process->exe));
        fputs(",\"args\":", out);
        write_json_arguments(out, process);
        fputc('}', out);
        first = false;
    }
}

static void write_json_sources(FILE *out, int connection) {
    bool first = true;
    for (int i = 0; i < source_count; i++) {
        if (sources[i].connection != connection) continue;
        fprintf(out, "%s%u", first ? "" : ",", sources[i].port);
        first = false;
    }
}

static void write_json_connections(FILE *out, const int *numbers) {
    for (int i = 0; i < connection_count; i++) {
        const struct connection *connection = &connections[i];
        char address[INET6_ADDRSTRLEN];
        if (!inet_ntop(connection->destination.ipv4 ? AF_INET : AF_INET6, connection->destination.address, address,
                       sizeof(address)))
            die_with_reason("Cannot format an address", errno);
        fprintf(out, "%s{\"process\":%d,\"address\":\"%s\",\"port\":%u,\"sources\":[", i ? "," : "",
                numbers[connection->process], address, connection->destination.port);
        write_json_sources(out, i);
        fputs("]}", out);
    }
}

static void write_json_writes(FILE *out, const int *numbers) {
    for (int i = 0; i < written_count; i++) {
        fprintf(out, "%s{\"process\":%d,\"path\":", i ? "," : "", numbers[written_paths[i].process]);
        write_json_text(out, (const unsigned char *)written_paths[i].path, strlen(written_paths[i].path));
        fputc('}', out);
    }
}

static void write_json_incidents(FILE *out, const int *numbers) {
    static const char *const kinds[] = {[INCIDENT_MEMORY_READ] = "memory_read",
                                        [INCIDENT_REVERSE_SHELL] = "reverse_shell",
                                        [INCIDENT_ATTACKER] = "attacker"};
    for (int i = 0; i < incident_count; i++) {
        const struct incident *incident = &incidents[i];
        fprintf(out, "%s{\"kind\":\"%s\",\"process\":%d,\"target\":", i ? "," : "", kinds[incident->kind],
                numbers[incident->process]);
        if (incident->target) write_json_text(out, (const unsigned char *)incident->target, strlen(incident->target));
        else fputs("null", out);
        fprintf(out, ",\"refused\":%s,\"count\":%llu}", incident->refused ? "true" : "false", incident->count);
    }
}

static void write_report(FILE *out, bool files, unsigned long long lost, enum guard_mode guard) {
    static const char *const guard_names[] = {[GUARD_UNAVAILABLE] = "unavailable",
                                              [GUARD_ALERT] = "alert",
                                              [GUARD_STOP] = "stop"};
    int *numbers = number_referenced_processes();
    fprintf(out, "{\"schema\":\"%s\",\"lost\":%llu,\"files\":%s,\"processes\":[", SCHEMA, lost,
            files ? "true" : "false");
    write_json_processes(out, numbers);
    fputs("],\"connections\":[", out);
    write_json_connections(out, numbers);
    fputs("],\"writes\":[", out);
    write_json_writes(out, numbers);
    fprintf(out, "],\"guard\":\"%s\",\"incidents\":[", guard_names[guard]);
    write_json_incidents(out, numbers);
    fputs("]}\n", out);
    free(numbers);
}

struct report_file {
    char temporary[PATH_MAX];
    const char *final_path;
    FILE *stream;
};

static struct report_file open_report_file(const char *final_path) {
    struct report_file file = {.final_path = final_path};
    if (snprintf(file.temporary, sizeof(file.temporary), "%s.%d.tmp", final_path, (int)getpid()) >=
        (int)sizeof(file.temporary))
        die("The output path is too long");
    int fd = open(file.temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) die_with_reason("Cannot create the output file", errno);
    if (fchmod(fd, 0644)) die_with_reason("Cannot set the output file mode", errno);
    file.stream = fdopen(fd, "w");
    if (!file.stream) die_with_reason("Cannot open the output file", errno);
    return file;
}

static void publish_report_file(struct report_file *file) {
    if (ferror(file->stream) || fclose(file->stream)) die_with_reason("Cannot write the output file", errno);
    if (rename(file->temporary, file->final_path)) die_with_reason("Cannot publish the output file", errno);
}

static void resolve_workspace(const char *requested) {
    char resolved[PATH_MAX];
    struct stat info;
    if (!realpath(requested, resolved) || stat(resolved, &info) || !S_ISDIR(info.st_mode))
        die("The workspace is not a directory");
    workspace_length = strlen(resolved);
    if (workspace_length == 0 || workspace_length >= WORKSPACE_CAPTURE) {
        workspace_length = 0;
        return;
    }
    memcpy(workspace_path, resolved, workspace_length + 1);
}

static struct bpf_object *load_programs(bool with_write_hook, int *error) {
    struct bpf_object *object = bpf_object__open_mem(sensor_bpf_object, sensor_bpf_object_end - sensor_bpf_object, NULL);
    if (!object) die_with_reason("Cannot open the embedded programs", errno);
    struct bpf_program *write_hook = bpf_object__find_program_by_name(object, "record_write_open");
    if (!write_hook || bpf_program__set_autoload(write_hook, with_write_hook))
        die("The embedded programs are missing the file write hook");
    *error = -bpf_object__load(object);
    if (!*error) return object;
    bpf_object__close(object);
    return NULL;
}

static struct bpf_object *load_programs_with_fallback(bool *files) {
    int error;
    struct bpf_object *object = workspace_length ? load_programs(true, &error) : NULL;
    *files = object != NULL;
    if (!object) object = load_programs(false, &error);
    if (!object) die_with_reason("Cannot load the programs", error);
    return object;
}

static int map_fd(struct bpf_object *object, const char *name) {
    int fd = bpf_object__find_map_fd_by_name(object, name);
    if (fd < 0) die("The embedded programs are missing a map");
    return fd;
}

static void publish_workspace_filter(struct bpf_object *object) {
    struct workspace_filter filter = {.length = workspace_length};
    memcpy(filter.path, workspace_path, workspace_length);
    __u32 zero = 0;
    if (bpf_map_update_elem(map_fd(object, "workspace"), &zero, &filter, BPF_ANY))
        die_with_reason("Cannot set the workspace", errno);
}

static struct bpf_link *attach_program(struct bpf_object *object, const char *name, int cgroup) {
    struct bpf_program *program = bpf_object__find_program_by_name(object, name);
    if (!program) die("The embedded programs are missing a program");
    return cgroup >= 0 ? bpf_program__attach_cgroup(program, cgroup) : bpf_program__attach(program);
}

struct attachments {
    struct bpf_link *links[3];
    int count;
    bool files;
};

static void keep_link(struct attachments *attachments, struct bpf_link *link, const char *failure) {
    if (!link) die_with_reason(failure, errno);
    attachments->links[attachments->count++] = link;
}

static void attach_all(struct bpf_object *object, struct attachments *attachments) {
    int cgroup = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cgroup < 0) die_with_reason("Cannot open the root cgroup", errno);
    keep_link(attachments, attach_program(object, "record_exec", -1), "Cannot watch process starts");
    keep_link(attachments, attach_program(object, "record_connect", cgroup), "Cannot watch connections");
    close(cgroup);
    if (!attachments->files) return;
    struct bpf_link *write_hook = attach_program(object, "record_write_open", -1);
    if (write_hook) attachments->links[attachments->count++] = write_hook;
    else attachments->files = false;
}

static void detach_all(struct attachments *attachments) {
    while (attachments->count > 0) bpf_link__destroy(attachments->links[--attachments->count]);
}

static bool is_host_name(const char *name) {
    size_t length = strlen(name), label_length = 0;
    if (length == 0 || length > HOST_NAME_LIMIT) return false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = name[i];
        if (c == '.') {
            if (label_length == 0) return false;
            label_length = 0;
            continue;
        }
        bool allowed = islower(c) || isdigit(c) || c == '-' || c == '_';
        if (!allowed || ++label_length > HOST_LABEL_LIMIT) return false;
    }
    return label_length > 0;
}

static struct name_key reversed_key(const char *name) {
    struct name_key key = {0};
    size_t length = strlen(name);
    for (size_t i = 0; i < length; i++) key.name[i] = name[length - 1 - i];
    key.name[length] = '.';
    key.prefixlen = (length + 1) * 8;
    return key;
}

static bool publish_name(int names, const char *name, bool entry_is_exact) {
    struct name_key key = reversed_key(name);
    struct name_entry entry = {.key_length = key.prefixlen / 8, .entry_is_exact = entry_is_exact};
    return bpf_map_update_elem(names, &key, &entry, BPF_ANY) == 0;
}

static bool is_covered_by_listed_suffix(int names, const char *name) {
    struct name_key key = reversed_key(name);
    struct name_entry covering;
    return bpf_map_lookup_elem(names, &key, &covering) == 0 && !covering.entry_is_exact;
}

static bool publish_address(int addresses, const char *text) {
    unsigned char listed[ADDRESS_BYTES] = IPV4_MAPPED_PREFIX;
    __u8 present = 1;
    bool is_ipv4 = inet_pton(AF_INET, text, &listed[IPV4_MAPPED_PREFIX_BYTES]) == 1;
    if (!is_ipv4 && inet_pton(AF_INET6, text, listed) != 1) return false;
    return bpf_map_update_elem(addresses, listed, &present, BPF_ANY) == 0;
}

static bool publish_entry_line(int names, int addresses, char *line, bool exact_pass) {
    char *space = strchr(line, ' ');
    if (!space || strchr(space + 1, ' ')) return false;
    *space = 0;
    const char *value = space + 1;
    bool entry_is_address = strcmp(line, "address") == 0;
    bool entry_is_exact = strcmp(line, "exact") == 0;
    if (!entry_is_address && !entry_is_exact && strcmp(line, "suffix") != 0) return false;
    if (entry_is_exact != exact_pass) return true;
    if (entry_is_address) return publish_address(addresses, value);
    if (!is_host_name(value)) return false;
    if (entry_is_exact) return is_covered_by_listed_suffix(names, value) || publish_name(names, value, true);
    return publish_name(names, value, false);
}

static bool publish_entries_in_pass(int names, int addresses, const char *entries, bool exact_pass) {
    char *copy = strdup(entries);
    if (!copy) die("Out of memory");
    char *remaining = copy;
    bool published = true;
    while (published && remaining && *remaining)
        published = publish_entry_line(names, addresses, strsep(&remaining, "\n"), exact_pass);
    free(copy);
    return published;
}

static char *read_guard_file(const char *path) {
    FILE *file = fopen(path, "re");
    if (!file) return NULL;
    char *text = malloc(GUARD_FILE_LIMIT + 1);
    if (!text) die("Out of memory");
    size_t length = fread(text, 1, GUARD_FILE_LIMIT + 1, file);
    bool usable = !ferror(file) && length <= GUARD_FILE_LIMIT && !memchr(text, 0, length);
    fclose(file);
    if (!usable) {
        free(text);
        return NULL;
    }
    text[length] = 0;
    return text;
}

static enum guard_mode parse_guard_mode(const char *text, const char **entries) {
    const char *newline = strchr(text, '\n');
    size_t length = newline ? (size_t)(newline - text) : strlen(text);
    *entries = newline ? newline + 1 : text + length;
    if (length == 5 && memcmp(text, "alert", 5) == 0) return GUARD_ALERT;
    if (length == 4 && memcmp(text, "stop", 4) == 0) return GUARD_STOP;
    return GUARD_UNAVAILABLE;
}

static const char *load_guard_programs(struct guard *guard, struct bpf_object *recording) {
    guard->object = bpf_object__open_mem(guard_bpf_object, guard_bpf_object_end - guard_bpf_object, NULL);
    if (!guard->object) return "Cannot open the embedded guard programs";
    static const char *const shared_maps[] = {"events", "lost_events"};
    for (size_t i = 0; i < sizeof(shared_maps) / sizeof(shared_maps[0]); i++) {
        struct bpf_map *map = bpf_object__find_map_by_name(guard->object, shared_maps[i]);
        if (!map || bpf_map__reuse_fd(map, map_fd(recording, shared_maps[i])))
            return "Cannot share the event buffer with the recording programs";
    }
    return bpf_object__load(guard->object) ? "Cannot load the guard programs" : NULL;
}

static const char *publish_guard_settings(struct guard *guard, enum guard_mode mode) {
    __u32 zero = 0, stops = mode == GUARD_STOP;
    if (bpf_map_update_elem(map_fd(guard->object, "stop_mode"), &zero, &stops, BPF_ANY))
        return "Cannot set the guard mode";
    __u8 present = 1;
    int protected_workers = 0;
    for (int i = 0; i < process_count; i++) {
        if (!is_job_worker(&processes[i])) continue;
        __u32 pid = processes[i].pid;
        if (bpf_map_update_elem(map_fd(guard->object, "runner_workers"), &pid, &present, BPF_ANY))
            return "Cannot protect the runner process";
        protected_workers++;
    }
    return protected_workers ? NULL : "No runner process to protect";
}

static const char *publish_guard_entries(struct guard *guard, const char *entries) {
    int names = map_fd(guard->object, "attacker_names"), addresses = map_fd(guard->object, "attacker_addresses");
    bool published = publish_entries_in_pass(names, addresses, entries, false) &&
                     publish_entries_in_pass(names, addresses, entries, true);
    return published ? NULL : "The guard file has an entry that cannot be used";
}

static const char *attach_guard_programs(struct guard *guard) {
    static const struct {
        const char *program;
        bool on_cgroup;
    } hooks[GUARD_PROGRAMS] = {{"guard_runner_memory", false}, {"guard_shell_input", false},
                               {"guard_dns_query", true},      {"guard_connect4", true},
                               {"guard_connect6", true},       {"guard_sendmsg4", true},
                               {"guard_sendmsg6", true}};
    int cgroup = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cgroup < 0) return "Cannot open the root cgroup";
    const char *failure = NULL;
    for (int i = 0; !failure && i < GUARD_PROGRAMS; i++) {
        struct bpf_link *link = attach_program(guard->object, hooks[i].program, hooks[i].on_cgroup ? cgroup : -1);
        if (link) guard->links[guard->link_count++] = link;
        else failure = "Cannot attach the guard programs";
    }
    close(cgroup);
    return failure;
}

static void stop_guard(struct guard *guard) {
    while (guard->link_count > 0) bpf_link__destroy(guard->links[--guard->link_count]);
    bpf_object__close(guard->object);
    guard->object = NULL;
}

static void start_guard(struct guard *guard, const char *guard_file, struct bpf_object *recording) {
    if (strcmp(guard_file, "-") == 0) return;
    const char *entries = "";
    char *text = read_guard_file(guard_file);
    enum guard_mode mode = text ? parse_guard_mode(text, &entries) : GUARD_UNAVAILABLE;
    const char *failure = NULL;
    if (!text) failure = "The guard file cannot be read";
    else if (mode == GUARD_UNAVAILABLE) failure = "The guard file does not start with alert or stop";
    if (!failure) failure = load_guard_programs(guard, recording);
    if (!failure) failure = publish_guard_settings(guard, mode);
    if (!failure) failure = publish_guard_entries(guard, entries);
    if (!failure) failure = attach_guard_programs(guard);
    free(text);
    if (failure) {
        fprintf(stderr, "The guard is unavailable: %s\n", failure);
        stop_guard(guard);
    } else {
        guard->mode = mode;
    }
}

static void install_stop_handlers(void) {
    struct sigaction action = {.sa_handler = request_stop};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL))
        die_with_reason("Cannot handle stop signals", errno);
}

static void raise_locked_memory_limit(void) {
    struct rlimit unlimited = {RLIM_INFINITY, RLIM_INFINITY};
    setrlimit(RLIMIT_MEMLOCK, &unlimited);
}

static void drain_events(struct ring_buffer *events) {
    int consumed;
    do {
        consumed = ring_buffer__consume(events);
        if (consumed < 0) die_with_reason("Cannot read events", -consumed);
    } while (consumed > 0);
}

static void read_events_until_stopped(struct ring_buffer *events) {
    struct timespec interval = {.tv_sec = 0, .tv_nsec = POLL_INTERVAL_NS};
    while (!stop_requested) {
        drain_events(events);
        nanosleep(&interval, NULL);
    }
}

static unsigned long long lost_in_programs(struct bpf_object *object) {
    __u32 zero = 0;
    __u64 lost;
    if (bpf_map_lookup_elem(map_fd(object, "lost_events"), &zero, &lost))
        die_with_reason("Cannot read the lost event count", errno);
    return lost;
}

static void announce_ready(void) {
    if (puts("READY") == EOF || fflush(stdout)) die_with_reason("Cannot announce readiness", errno);
}

int main(int argc, char **argv) {
    if (argc != 4) die("Usage: zeropath-sensor OUTPUT_JSON WORKSPACE GUARD_FILE");
    install_stop_handlers();
    memset(process_slots, 0xff, sizeof(process_slots));
    memset(written_slots, 0xff, sizeof(written_slots));
    calibrate_clocks();
    resolve_workspace(argv[2]);
    struct report_file report = open_report_file(argv[1]);
    libbpf_set_print(forward_libbpf_messages);
    raise_locked_memory_limit();
    struct attachments attachments = {0};
    struct bpf_object *object = load_programs_with_fallback(&attachments.files);
    publish_workspace_filter(object);
    attach_all(object, &attachments);
    struct ring_buffer *events = ring_buffer__new(map_fd(object, "events"), handle_event, NULL, NULL);
    if (!events) die_with_reason("Cannot open the event buffer", errno);
    seed_running_processes();
    struct guard guard = {0};
    start_guard(&guard, argv[3], object);
    announce_ready();
    read_events_until_stopped(events);
    bool files = attachments.files;
    detach_all(&attachments);
    stop_guard(&guard);
    drain_events(events);
    write_report(report.stream, files, lost_count + lost_in_programs(object), guard.mode);
    publish_report_file(&report);
    return 0;
}
