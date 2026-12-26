// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"context"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestParseProbe(t *testing.T) {
	tests := map[string]struct {
		input    string
		expected *ProbeSpec
		wantErr  bool
		errMsg   string
	}{
		"kprobe_valid": {
			input: "kprobe:vfs_read",
			expected: &ProbeSpec{
				Mode:   ProbeModeKprobe,
				Symbol: "vfs_read",
			},
			wantErr: false,
		},
		"kretprobe_valid": {
			input: "kretprobe:vfs_read",
			expected: &ProbeSpec{
				Mode:   ProbeModeKretprobe,
				Symbol: "vfs_read",
			},
			wantErr: false,
		},
		"uprobe_valid": {
			input: "uprobe:/usr/lib/libc.so.6:malloc",
			expected: &ProbeSpec{
				Mode:   ProbeModeUprobe,
				Target: "/usr/lib/libc.so.6",
				Symbol: "malloc",
			},
			wantErr: false,
		},
		"uretprobe_valid": {
			input: "uretprobe:/usr/lib/libc.so.6:malloc",
			expected: &ProbeSpec{
				Mode:   ProbeModeUretprobe,
				Target: "/usr/lib/libc.so.6",
				Symbol: "malloc",
			},
			wantErr: false,
		},
		"kprobe_missing_symbol": {
			input:   "kprobe:",
			wantErr: true,
			errMsg:  "invalid format",
		},
		"kprobe_too_many_parts": {
			input:   "kprobe:symbol:extra",
			wantErr: true,
			errMsg:  "invalid format",
		},
		"kretprobe_missing_symbol": {
			input:   "kretprobe:",
			wantErr: true,
			errMsg:  "invalid format",
		},
		"uprobe_missing_symbol": {
			input:   "uprobe:/usr/lib/libc.so.6",
			wantErr: true,
			errMsg:  "invalid format",
		},
		"uprobe_empty_symbol": {
			input:   "uprobe:/usr/lib/libc.so.6:",
			wantErr: true,
			errMsg:  "invalid format",
		},
		"uprobe_missing_target": {
			input:   "uprobe::malloc",
			wantErr: true,
			errMsg:  "invalid format",
		},
		"uretprobe_empty_symbol": {
			input:   "uretprobe:/bin/bash:",
			wantErr: true,
			errMsg:  "invalid format",
		},
		"unknown_probe_type": {
			input:   "tracepoint:syscalls:sys_enter_read",
			wantErr: true,
			errMsg:  "unknown probe type",
		},
		"empty_string": {
			input:   "",
			wantErr: true,
			errMsg:  "invalid format",
		},
		"no_colon": {
			input:   "kprobe",
			wantErr: true,
			errMsg:  "invalid format",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := ParseProbe(tc.input)

			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.errMsg)
				assert.Nil(t, got)
			} else {
				require.NoError(t, err)
				require.NotNil(t, got)
				assert.Equal(t, tc.expected.Mode, got.Mode)
				assert.Equal(t, tc.expected.Symbol, got.Symbol)
				if tc.expected.Target != "" {
					assert.Equal(t, tc.expected.Target, got.Target)
				}
			}
		})
	}
}

type snapshotTestProbe struct {
	profile samples.SnapshotProfile
}

func (p *snapshotTestProbe) Load(context.Context, ProbeRegistrar, *ProbeContext) error {
	return nil
}

func (p *snapshotTestProbe) Unload() error {
	return nil
}

func (p *snapshotTestProbe) ProduceSnapshots() []samples.SnapshotProfile {
	return []samples.SnapshotProfile{p.profile}
}

func TestEnableRegistersSnapshotSource(t *testing.T) {
	profileType := &samples.TypeMetadata{}
	probe := &snapshotTestProbe{profile: samples.SnapshotProfile{ProfileType: profileType}}
	tracer := &Tracer{origins: &pm.OriginRegistry{}, lifecycleCtx: context.Background()}

	require.NoError(t, tracer.Enable(context.Background(), probe))

	profiles := tracer.ProduceSnapshots()
	require.Len(t, profiles, 1)
	assert.Same(t, profileType, profiles[0].ProfileType)
}

type fakeFDer int

func (f fakeFDer) FD() int { return int(f) }

func TestProbeUnwinderJobsTracepoint(t *testing.T) {
	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)

	tpSpec, ok := coll.Programs["tracepoint__external"]
	require.True(t, ok, "embedded ELF must contain tracepoint__external")
	assert.Equal(t, cebpf.TracePoint, tpSpec.Type)
	assert.Equal(t, "tracepoint/external", tpSpec.SectionName)

	// Verify real support CollectionSpec prepares tracepoint-typed jobs.
	progs := []ProgLoaderHelper{
		{ProgID: uint32(support.ProgUnwindStop), Name: "unwind_stop", Enable: true},
		{Name: "tracepoint__external", NoTailCallTarget: true, Enable: true},
	}
	jobs, err := probeUnwinderJobs(coll, nil, progs, 10, 20, nil, 50, nil, cebpf.TracePoint, "tp")
	require.NoError(t, err)
	require.Len(t, jobs, 2)

	assert.Equal(t, cebpf.TracePoint, jobs[0].progSpec.Type)
	assert.Equal(t, "tp_unwind_stop", jobs[0].progSpec.Name)
	assert.False(t, jobs[0].noTailCallTarget)

	assert.Equal(t, cebpf.TracePoint, jobs[1].progSpec.Type)
	assert.Equal(t, "tracepoint__external", jobs[1].progSpec.Name)
	assert.True(t, jobs[1].noTailCallTarget)

	// Verify progArrayReferences / FD rewriting directly on real ELF instructions:
	// perf_progs & per_cpu_records on tracepoint__external, and trace_cache_tmp
	// on unwind_stop.
	const (
		perfProgsFD     = 10
		perCPURecordsFD = 20
		tpProgsFD       = 30
		perCPURecordsKp = 40
		traceCacheTmpFD = 50
		traceCacheKpFD  = 60
	)
	tpInsns := jobs[1].progSpec.Instructions
	var perfOrigCount, recOrigCount int
	for i := range tpInsns {
		switch tpInsns[i].Reference() {
		case "perf_progs":
			require.NoError(t, tpInsns[i].AssociateMap(fakeFDer(perfProgsFD)))
			perfOrigCount++
		case "per_cpu_records":
			require.NoError(t, tpInsns[i].AssociateMap(fakeFDer(perCPURecordsFD)))
			recOrigCount++
		}
	}
	require.Positive(t, perfOrigCount, "real tracepoint__external must reference perf_progs")
	require.Positive(t, recOrigCount, "real tracepoint__external must reference per_cpu_records")

	perfRefs := progArrayReferences(perfProgsFD, tpInsns)
	require.Len(t, perfRefs, perfOrigCount)
	for _, idx := range perfRefs {
		require.NoError(t, tpInsns[idx].AssociateMap(fakeFDer(tpProgsFD)))
		assert.Equal(t, tpProgsFD, tpInsns[idx].Map().FD())
	}

	recRefs := progArrayReferences(perCPURecordsFD, tpInsns)
	require.Len(t, recRefs, recOrigCount)
	for _, idx := range recRefs {
		require.NoError(t, tpInsns[idx].AssociateMap(fakeFDer(perCPURecordsKp)))
		assert.Equal(t, perCPURecordsKp, tpInsns[idx].Map().FD())
	}

	stopInsns := jobs[0].progSpec.Instructions
	var cacheOrigCount int
	for i := range stopInsns {
		if stopInsns[i].Reference() == "trace_cache_tmp" {
			require.NoError(t, stopInsns[i].AssociateMap(fakeFDer(traceCacheTmpFD)))
			cacheOrigCount++
		}
	}
	require.Positive(t, cacheOrigCount, "real unwind_stop must reference trace_cache_tmp")

	cacheRefs := progArrayReferences(traceCacheTmpFD, stopInsns)
	require.Len(t, cacheRefs, cacheOrigCount)
	for _, idx := range cacheRefs {
		require.NoError(t, stopInsns[idx].AssociateMap(fakeFDer(traceCacheKpFD)))
		assert.Equal(t, traceCacheKpFD, stopInsns[idx].Map().FD())
	}
}
