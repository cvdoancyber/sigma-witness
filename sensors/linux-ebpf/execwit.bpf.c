// SPDX-License-Identifier: GPL-2.0
//
// execwit - process-execution sensor used by sigma-witness.
//
// One object provides the raw material for four sensor designs:
//   * kernel-argv : argv and filename copied in the kernel at execve() entry,
//                   from two different hooks recorded side by side:
//                   - the per-syscall tracepoints syscalls:sys_enter_execve[at]
//                     (as libbpf-tools' execsnoop and bpftrace scripts do),
//                   - the raw tracepoint raw_syscalls:sys_enter, filtered on
//                     the syscall number (as Falco and Tracee do);
//   * procfs      : only the pid is taken from the kernel, user space reads
//                   /proc/<pid>/... afterwards,
//   * comm-only   : only the 16-byte task name.
// Records go to one ring buffer and carry the CPU they were produced on;
// user space joins them (sigmawitness/sensors).
//
// Maps use the legacy "maps" section layout so that the project's own
// dependency-free loader (no libbpf, no BTF) can create them.

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

#define MAX_ARGS 32
#define ARG_LEN 256
#define FNAME_LEN 256

#if defined(__TARGET_ARCH_x86)
#define NR_EXECVE 59
#define NR_EXECVEAT 322
#define PT_ARG0 112             /* offsetof(struct pt_regs, di) */
#define PT_ARG1 104             /* si */
#define PT_ARG2 96              /* dx */
#elif defined(__TARGET_ARCH_arm64)
#define NR_EXECVE 221
#define NR_EXECVEAT 281
#define PT_ARG0 0               /* offsetof(struct pt_regs, regs[0]) */
#define PT_ARG1 8
#define PT_ARG2 16
#else
#error "build with -D__TARGET_ARCH_x86 or -D__TARGET_ARCH_arm64"
#endif

enum { REC_ARGS = 1, REC_EXEC = 2, REC_FORK = 3 };
enum { HOOK_TP = 0, HOOK_RAW = 1 };
#define ARGS_MORE 1             /* aux flags of REC_ARGS */
#define ARGS_RAW 2

struct legacy_map_def {
    unsigned int type, key_size, value_size, max_entries, map_flags;
};

struct hdr {
    __u16 type;
    __u16 cpu;      /* bpf_get_smp_processor_id() */
    __u32 pid;      /* tid of the current task */
    __u32 tgid;
    __u32 aux;      /* REC_EXEC: old_pid, REC_FORK: child pid, REC_ARGS: ARGS_* flags */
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

/* Health counters read by user space: records emitted / lost, user-memory copies that faulted. */
enum { CTR_ARGS_TP, CTR_ARGS_TP_LOST, CTR_ARGS_RAW, CTR_ARGS_RAW_LOST, CTR_EXEC, CTR_EXEC_LOST, CTR_FORK,
       CTR_FORK_LOST, CTR_FNAME_FAULT, CTR_ARGV_FAULT, NCTR };
struct legacy_map_def SEC("maps") counters = {
    .type = BPF_MAP_TYPE_ARRAY, .key_size = 4, .value_size = 8, .max_entries = NCTR,
};

static __always_inline void count(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&counters, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline __u32 cfg(__u32 idx, __u32 dflt, __u32 max)
{
    __u32 *v = bpf_map_lookup_elem(&config, &idx);
    __u32 x = (v && *v) ? *v : dflt;
    return x > max ? max : x;
}

static __always_inline int capture(const char *filename, const char *const *argv, __u32 hook)
{
    __u32 zero = 0;
    struct args_rec *r = bpf_map_lookup_elem(&scratch, &zero);
    if (!r)
        return 0;
    __u32 max_args = cfg(0, MAX_ARGS, MAX_ARGS);
    __u32 arg_len = cfg(1, ARG_LEN, ARG_LEN);
    __u64 id = bpf_get_current_pid_tgid();
    r->h.type = REC_ARGS;
    r->h.cpu = bpf_get_smp_processor_id();
    r->h.pid = (__u32)id;
    r->h.tgid = id >> 32;
    r->h.aux = hook == HOOK_RAW ? ARGS_RAW : 0;
    r->h.ts = bpf_ktime_get_boot_ns();
    r->nargs = 0;
    r->arg_len = arg_len;
    if (bpf_probe_read_user_str(r->fname, sizeof(r->fname), filename) < 0)
        count(CTR_FNAME_FAULT);     /* the helper zeroes the buffer on failure */
    for (int i = 0; i < MAX_ARGS; i++) {
        const char *p = NULL;
        if (bpf_probe_read_user(&p, sizeof(p), &argv[i]) < 0) {
            count(CTR_ARGV_FAULT);
            break;
        }
        if (!p)
            break;
        if ((__u32)i >= max_args) {
            r->h.aux |= ARGS_MORE;
            break;
        }
        long n = bpf_probe_read_user_str(r->args[i], arg_len, p);
        if (n < 0)
            count(CTR_ARGV_FAULT);
        r->len[i] = n > 0 ? (__u32)n : 0;
        r->nargs = i + 1;
    }
    long err = bpf_ringbuf_output(&events, r, sizeof(*r), 0);
    if (hook == HOOK_RAW)
        count(err ? CTR_ARGS_RAW_LOST : CTR_ARGS_RAW);
    else
        count(err ? CTR_ARGS_TP_LOST : CTR_ARGS_TP);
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
    return capture(ctx->filename, ctx->argv, HOOK_TP);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int enter_execveat(struct enter_execveat_ctx *ctx)
{
    return capture(ctx->filename, ctx->argv, HOOK_TP);
}

/* raw_syscalls:sys_enter(struct pt_regs *regs, long id) - runs for every system call */
struct raw_sys_enter_ctx {
    __u64 regs;
    __u64 id;
};

static __always_inline const void *reg(__u64 regs, int off)
{
    const void *v = NULL;
    bpf_probe_read_kernel(&v, sizeof(v), (const void *)regs + off);
    return v;
}

SEC("raw_tracepoint/sys_enter")
int raw_sys_enter(struct raw_sys_enter_ctx *ctx)
{
    __u64 regs = ctx->regs;
    const char *filename;
    const char *const *argv;
    if (ctx->id == NR_EXECVE) {
        filename = reg(regs, PT_ARG0);
        argv = reg(regs, PT_ARG1);
    } else if (ctx->id == NR_EXECVEAT) {
        filename = reg(regs, PT_ARG1);
        argv = reg(regs, PT_ARG2);
    } else {
        return 0;
    }
    return capture(filename, argv, HOOK_RAW);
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
    if (!e) {
        count(CTR_EXEC_LOST);
        return 0;
    }
    __u64 id = bpf_get_current_pid_tgid();
    __u64 ug = bpf_get_current_uid_gid();
    e->h.type = REC_EXEC;
    e->h.cpu = bpf_get_smp_processor_id();
    e->h.pid = (__u32)ctx->pid;
    e->h.tgid = id >> 32;
    e->h.aux = (__u32)ctx->old_pid;
    e->h.ts = bpf_ktime_get_boot_ns();
    e->uid = (__u32)ug;
    e->gid = ug >> 32;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_probe_read_kernel_str(e->fname, sizeof(e->fname), (void *)ctx + (ctx->filename_loc & 0xFFFF));
    bpf_ringbuf_submit(e, 0);
    count(CTR_EXEC);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int process_fork(void *ctx)
{
    struct hdr *f = bpf_ringbuf_reserve(&events, sizeof(*f), 0);
    if (!f) {
        count(CTR_FORK_LOST);
        return 0;
    }
    __u32 off = cfg(2, 20, 64);
    __s32 child = 0;
    bpf_probe_read_kernel(&child, sizeof(child), ctx + off);
    __u64 id = bpf_get_current_pid_tgid();
    f->type = REC_FORK;
    f->cpu = bpf_get_smp_processor_id();
    f->pid = (__u32)id;
    f->tgid = id >> 32;
    f->aux = (__u32)child;
    f->ts = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(f, 0);
    count(CTR_FORK);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
