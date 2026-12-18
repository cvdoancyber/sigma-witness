// SPDX-License-Identifier: GPL-2.0
//
// execwit - process-execution sensor used by sigma-witness.
//
// One object provides the raw material for three sensor designs:
//   * kernel-argv : argv and filename copied in the kernel at execve() entry
//                   (bounded like bcc's execsnoop: MAX_ARGS x ARG_LEN),
//   * procfs      : only the pid is taken from the kernel, user space reads
//                   /proc/<pid>/... afterwards,
//   * comm-only   : only the 16-byte task name.
// Records go to one ring buffer; user space joins them (sigmawitness/sensors).
//
// Maps use the legacy "maps" section layout so that the project's own
// dependency-free loader (no libbpf, no BTF) can create them.

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

#define MAX_ARGS 32
#define ARG_LEN 256
#define FNAME_LEN 256

enum { REC_ARGS = 1, REC_EXEC = 2, REC_FORK = 3 };

struct legacy_map_def {
    unsigned int type, key_size, value_size, max_entries, map_flags;
};

struct hdr {
    __u32 type;
    __u32 pid;      /* tid of the current task */
    __u32 tgid;
    __u32 aux;      /* REC_EXEC: old_pid, REC_FORK: child pid, REC_ARGS: flags */
    __u64 ts;       /* bpf_ktime_get_boot_ns() */
};

struct args_rec {
    struct hdr h;
    __u32 nargs;                /* arguments copied */
    __u32 arg_len;              /* per-argument cap in force */
    __u32 len[MAX_ARGS];        /* bytes copied per argument, including NUL */
    char fname[FNAME_LEN];      /* execve() path argument, user copy */
    char args[MAX_ARGS][ARG_LEN];
};

struct exec_rec {
    struct hdr h;
    __u32 uid, gid;
    char comm[16];
    char fname[FNAME_LEN];      /* bprm->filename, kernel copy */
};

struct legacy_map_def SEC("maps") events = {
    .type = BPF_MAP_TYPE_RINGBUF, .max_entries = 1 << 23,
};
struct legacy_map_def SEC("maps") scratch = {
    .type = BPF_MAP_TYPE_PERCPU_ARRAY, .key_size = 4, .value_size = sizeof(struct args_rec), .max_entries = 1,
};
/* config[0] max args, config[1] arg length cap, config[2] offset of child_pid in sched_process_fork */
struct legacy_map_def SEC("maps") config = {
    .type = BPF_MAP_TYPE_ARRAY, .key_size = 4, .value_size = 4, .max_entries = 4,
};

static __always_inline __u32 cfg(__u32 idx, __u32 dflt, __u32 max)
{
    __u32 *v = bpf_map_lookup_elem(&config, &idx);
    __u32 x = (v && *v) ? *v : dflt;
    return x > max ? max : x;
}

static __always_inline int capture(const char *filename, const char *const *argv)
{
    __u32 zero = 0;
    struct args_rec *r = bpf_map_lookup_elem(&scratch, &zero);
    if (!r)
        return 0;
    __u32 max_args = cfg(0, MAX_ARGS, MAX_ARGS);
    __u32 arg_len = cfg(1, ARG_LEN, ARG_LEN);
    __u64 id = bpf_get_current_pid_tgid();
    r->h.type = REC_ARGS;
    r->h.pid = (__u32)id;
    r->h.tgid = id >> 32;
    r->h.aux = 0;
    r->h.ts = bpf_ktime_get_boot_ns();
    r->nargs = 0;
    r->arg_len = arg_len;
    bpf_probe_read_user_str(r->fname, sizeof(r->fname), filename);
    for (int i = 0; i < MAX_ARGS; i++) {
        const char *p = NULL;
        if (bpf_probe_read_user(&p, sizeof(p), &argv[i]) < 0 || !p)
            break;
        if ((__u32)i >= max_args) {
            r->h.aux |= 1;      /* more arguments than captured */
            break;
        }
        long n = bpf_probe_read_user_str(r->args[i], arg_len, p);
        r->len[i] = n > 0 ? (__u32)n : 0;
        r->nargs = i + 1;
    }
    bpf_ringbuf_output(&events, r, sizeof(*r), 0);
    return 0;
}

struct enter_execve_ctx {
    __u64 common;
    __s32 nr;
    __u32 pad;
    const char *filename;
    const char *const *argv;
    const char *const *envp;
};

struct enter_execveat_ctx {
    __u64 common;
    __s32 nr;
    __u32 pad;
    __u64 fd;
    const char *filename;
    const char *const *argv;
    const char *const *envp;
    __u64 flags;
};

SEC("tracepoint/syscalls/sys_enter_execve")
int enter_execve(struct enter_execve_ctx *ctx)
{
    return capture(ctx->filename, ctx->argv);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int enter_execveat(struct enter_execveat_ctx *ctx)
{
    return capture(ctx->filename, ctx->argv);
}

struct sched_exec_ctx {
    __u64 common;
    __u32 filename_loc;
    __s32 pid;
    __s32 old_pid;
};

SEC("tracepoint/sched/sched_process_exec")
int process_exec(struct sched_exec_ctx *ctx)
{
    struct exec_rec *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    __u64 id = bpf_get_current_pid_tgid();
    __u64 ug = bpf_get_current_uid_gid();
    e->h.type = REC_EXEC;
    e->h.pid = (__u32)ctx->pid;
    e->h.tgid = id >> 32;
    e->h.aux = (__u32)ctx->old_pid;
    e->h.ts = bpf_ktime_get_boot_ns();
    e->uid = (__u32)ug;
    e->gid = ug >> 32;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_probe_read_kernel_str(e->fname, sizeof(e->fname), (void *)ctx + (ctx->filename_loc & 0xFFFF));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int process_fork(void *ctx)
{
    struct hdr *f = bpf_ringbuf_reserve(&events, sizeof(*f), 0);
    if (!f)
        return 0;
    __u32 off = cfg(2, 20, 64);
    __s32 child = 0;
    bpf_probe_read_kernel(&child, sizeof(child), ctx + off);
    __u64 id = bpf_get_current_pid_tgid();
    f->type = REC_FORK;
    f->pid = (__u32)id;
    f->tgid = id >> 32;
    f->aux = (__u32)child;
    f->ts = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(f, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
