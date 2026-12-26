#include "bpfdefs.h"
#include "tracemgmt.h"
#include "types.h"

// origin_id_probe is set during load time.
BPF_RODATA_VAR(u16, origin_id_probe, 0)

// probe__generic captures a trace, carrying *value as its context value if
// value is non-NULL. regs may be NULL for program types without pt_regs context
// (such as tracepoints); ctx must be the real BPF program context.
static EBPF_INLINE int probe__generic(void *ctx, struct pt_regs *regs, const u64 *value)
{
  u32 pid          = 0;
  u32 tid          = 0;
  u64 group_leader = 0;
  if (!get_pid_tgid_leader(&pid, &tid, &group_leader)) {
    return 0;
  }

  if (pid == 0 || tid == 0) {
    return 0;
  }

  u64 ts = bpf_ktime_get_boot_ns();

  PerCPURecord *record __free(record) = prepare_trace(origin_id_probe, pid, tid, group_leader, ts);
  if (!record) {
    return 0;
  }
  if (value) {
    set_generic_param(0);
    u64 *values = push_context_values(&record->trace, 1);
    if (!values) {
      return 0;
    }
    values[0] = *value;
  }
  return unwind_trace_ctx(ctx, regs, record, true);
}

// kprobe__generic serves as entry point for kprobe based profiling.
SEC("kprobe/generic")
int kprobe__generic(struct pt_regs *ctx)
{
  return probe__generic(ctx, ctx, NULL);
}

// ext_probe_value enables externally hosted probes to forward values
// related to the stack unwinding.
struct external_probe_value_t {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, int);
  __type(value, u64);
  __uint(max_entries, 1);
} ext_probe_value SEC(".maps");

// probe__external loads the per-CPU context payload and captures a trace.
static EBPF_INLINE int probe__external(void *ctx, struct pt_regs *regs)
{
  int key    = 0;
  u64 *value = bpf_map_lookup_elem(&ext_probe_value, &key);
  if (!value) {
    set_generic_param(0);
    DEBUG_PRINT("Failed to read value from ext_probe_value");
    return 0;
  }
  return probe__generic(ctx, regs, value);
}

// kprobe__external serves as tail call target for externally hosted kprobe based probes.
SEC("kprobe/external")
int kprobe__external(struct pt_regs *ctx)
{
  return probe__external(ctx, ctx);
}

// perf_event__external serves as tail call target for externally hosted perf_event based probes.
SEC("perf_event/external")
int perf_event__external(struct bpf_perf_event_data *ctx)
{
  return probe__external(ctx, (struct pt_regs *)&ctx->regs);
}

// tracepoint__external serves as tail call target for externally hosted tracepoint based probes.
// ctx is never dereferenced so max_ctx_offset stays 0 across arbitrary tracepoint schemas.
SEC("tracepoint/external")
int tracepoint__external(void *ctx)
{
  return probe__external(ctx, NULL);
}
