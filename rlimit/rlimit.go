// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rlimit // import "go.opentelemetry.io/ebpf-profiler/rlimit"

import (
	"fmt"
	"sync"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
)

var (
	memlockMu          sync.Mutex
	memlockActive      int
	memlockSaved       unix.Rlimit
	memlockNeedRestore bool
)

// MaximizeMemlock updates the memlock resource limit to RLIM_INFINITY.
// Concurrent callers are reference-counted so the original limit is only
// restored once the last caller invokes its returned restore function.
// Calling the restore function more than once is a no-op.
// If RLIMIT_MEMLOCK is already unlimited, MaximizeMemlock is a no-op so it
// neither fails when CAP_SYS_RESOURCE was dropped nor lowers an externally
// raised limit (for example after cilium/ebpf/rlimit.RemoveMemlock()).
func MaximizeMemlock() (func(), error) {
	memlockMu.Lock()
	if memlockActive == 0 {
		var cur unix.Rlimit
		if err := unix.Prlimit(0, unix.RLIMIT_MEMLOCK, nil, &cur); err != nil {
			memlockMu.Unlock()
			return nil, fmt.Errorf("failed to get current rlimit: %w", err)
		}
		if cur.Cur == unix.RLIM_INFINITY && cur.Max == unix.RLIM_INFINITY {
			memlockNeedRestore = false
		} else {
			tmpLimit := unix.Rlimit{
				Cur: unix.RLIM_INFINITY,
				Max: unix.RLIM_INFINITY,
			}
			if err := unix.Prlimit(0, unix.RLIMIT_MEMLOCK, &tmpLimit, &memlockSaved); err != nil {
				memlockMu.Unlock()
				return nil, fmt.Errorf("failed to set temporary rlimit: %w", err)
			}
			memlockNeedRestore = true
		}
	}
	memlockActive++
	memlockMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			memlockMu.Lock()
			defer memlockMu.Unlock()
			memlockActive--
			if memlockActive == 0 && memlockNeedRestore {
				memlockNeedRestore = false
				if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &memlockSaved); err != nil {
					// TODO: Used to be log.Fatalf, revisit with error propagation if needed
					log.Errorf("Failed to set old rlimit: %v", err)
				}
			}
		})
	}, nil
}
