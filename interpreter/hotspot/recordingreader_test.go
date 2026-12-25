// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package hotspot

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecordingReader(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}

	rr := newRecordingReader(bytes.NewReader(data), 0, 2)
	for i := 0; i < len(data)-1; i++ {
		b, err := rr.ReadByte()
		require.NoError(t, err)
		assert.Equal(t, data[i], b)
	}
	assert.Len(t, rr.GetBuffer(), len(data)-1)
}

type endlessReader struct{}

func (endlessReader) ReadAt(p []byte, _ int64) (int, error) {
	for i := range p {
		p[i] = 0xaa
	}
	return len(p), nil
}

func TestRecordingReaderMaxBufferSize(t *testing.T) {
	rr := newRecordingReader(endlessReader{}, 0, 256)
	read := 0
	var caps []int
	lastCap := 0
	for read <= maxRecordingReaderBuf {
		if _, err := rr.ReadByte(); err != nil {
			break
		}
		if cap(rr.buf) != lastCap {
			lastCap = cap(rr.buf)
			caps = append(caps, lastCap)
		}
		read++
	}

	// The reader must stop at the size cap and grow capacity geometrically.
	assert.Equal(t, maxRecordingReaderBuf, read)
	assert.Len(t, rr.buf, maxRecordingReaderBuf)
	assert.Equal(t, maxRecordingReaderBuf, cap(rr.buf))
	assert.Equal(t, []int{256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288, 1048576}, caps)
}

func TestRecordingReaderPartialEOFAndTightGetBuffer(t *testing.T) {
	// Partial read paired with io.EOF must still yield all returned bytes before EOF.
	data := []byte{0x11, 0x22, 0x33}
	rr := newRecordingReader(bytes.NewReader(data), 0, 2)
	var got []byte
	for {
		b, err := rr.ReadByte()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		got = append(got, b)
	}
	assert.Equal(t, data, got)
	buf := rr.GetBuffer()
	assert.Equal(t, data, buf)
	// Confirm GetBuffer returns a detached copy (does not alias rr.buf).
	rr.buf[0] ^= 0xff
	assert.Equal(t, data, buf)
}
