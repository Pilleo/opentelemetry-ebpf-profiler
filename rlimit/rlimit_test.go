// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rlimit

import (
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestMaximizeMemlockConcurrentAndIdempotent(t *testing.T) {
	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)

	var (
		mu         sync.Mutex
		skipErr    error
		restores   []func()
	)

	for range workers {
		go func() {
			defer wg.Done()
			restore, err := MaximizeMemlock()
			if err != nil {
				if errors.Is(err, unix.EPERM) {
					mu.Lock()
					if skipErr == nil {
						skipErr = err
					}
					mu.Unlock()
					return
				}
				t.Errorf("MaximizeMemlock() failed: %v", err)
				return
			}
			// Calling restore twice must be safe and must not underflow memlockActive.
			mu.Lock()
			restores = append(restores, restore)
			mu.Unlock()
		}()
	}
	wg.Wait()

	if skipErr != nil {
		for _, r := range restores {
			r()
		}
		t.Skipf("skipping: unprivileged environment cannot raise RLIMIT_MEMLOCK: %v", skipErr)
	}

	require.Len(t, restores, workers)
	memlockMu.Lock()
	require.Equal(t, workers, memlockActive)
	memlockMu.Unlock()

	for _, r := range restores {
		r()
		r() // idempotent second call
	}

	memlockMu.Lock()
	require.Zero(t, memlockActive)
	memlockMu.Unlock()
}
