// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package hotspot // import "go.opentelemetry.io/ebpf-profiler/interpreter/hotspot"

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// RecordingReader allows reading data from the remote process using io.ReadByte interface.
// It provides basic buffering by reading memory in pieces of 'chunk' bytes and it also
// records all read memory in a backing buffer to be later stored as a whole.
type RecordingReader struct {
	// reader is the ReaderAt from which we are reading the data from
	reader io.ReaderAt
	// buf contains all data read from the target process
	buf []byte
	// offs is the offset to continue reading from
	offs int64
	// i is the index to the buf[] byte which is to be returned next in ReadByte()
	i int
	// chunk is the number of bytes to read from target process when mora data is needed
	chunk int
}

// maxRecordingReaderBuf is the cap for how much memory a single RecordingReader
// may buffer. Real JIT line tables are small; this bounds attacker-forced growth.
const maxRecordingReaderBuf = 1 * 1024 * 1024

// ReadByte implements io.ByteReader interface to read memory single byte at a time.
func (rr *RecordingReader) ReadByte() (byte, error) {
	// Readahead to buffer if needed
	if rr.i >= len(rr.buf) {
		if len(rr.buf) >= maxRecordingReaderBuf {
			return 0, fmt.Errorf("recording reader exceeded maximum buffer size of %d bytes",
				maxRecordingReaderBuf)
		}
		readLen := min(rr.chunk, maxRecordingReaderBuf-len(rr.buf))
		oldLen := len(rr.buf)
		needed := oldLen + readLen
		if needed > cap(rr.buf) {
			newCap := min(max(cap(rr.buf)*2, needed), maxRecordingReaderBuf)
			buf := make([]byte, oldLen, newCap)
			copy(buf, rr.buf)
			rr.buf = buf
		}
		n, err := rr.reader.ReadAt(rr.buf[oldLen:needed], rr.offs)
		if err != nil && (n == 0 || !errors.Is(err, io.EOF)) {
			return 0, err
		}
		if n == 0 {
			return 0, io.ErrUnexpectedEOF
		}
		rr.offs += int64(n)
		rr.buf = rr.buf[:oldLen+n]
	}
	// Return byte from buffer
	b := rr.buf[rr.i]
	rr.i++
	return b, nil
}

// GetBuffer returns a tight copy of all data read so far so callers caching
// line tables do not retain spare doubling capacity.
func (rr *RecordingReader) GetBuffer() []byte {
	return bytes.Clone(rr.buf[0:rr.i])
}

// newRecordingReader returns a RecordingReader to read and record data from given start.
func newRecordingReader(reader io.ReaderAt, offs int64, chunkSize uint) *RecordingReader {
	return &RecordingReader{
		reader: reader,
		offs:   offs,
		chunk:  int(chunkSize),
	}
}
