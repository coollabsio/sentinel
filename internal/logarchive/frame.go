package logarchive

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

// frameReader splits a Docker log stream into the messages bollard's
// NewlineLogOutputDecoder yields over a Unix socket. A first byte of 0, 1 or
// 2 starts an 8-byte multiplexed frame header; any other byte starts a raw
// (TTY) message that runs to the next newline. At EOF, an incomplete header,
// payload or line is returned as one last message.
type frameReader struct {
	r *bufio.Reader
}

func newFrameReader(r io.Reader) *frameReader {
	return &frameReader{r: bufio.NewReaderSize(r, 64*1024)}
}

// next returns the next message, or io.EOF once the stream ends cleanly.
func (f *frameReader) next() ([]byte, error) {
	first, err := f.r.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] > 2 {
		line, err := f.r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return line, nil
		}
		return line, err
	}
	var header [8]byte
	if n, err := io.ReadFull(f.r, header[:]); err != nil {
		return eofRemainder(header[:n], err)
	}
	payload := make([]byte, binary.BigEndian.Uint32(header[4:]))
	if n, err := io.ReadFull(f.r, payload); err != nil {
		return eofRemainder(payload[:n], err)
	}
	return payload, nil
}

// buffered reports whether another message may be ready without a read, the
// point at which the Rust follower's ready_chunks batch would end.
func (f *frameReader) buffered() bool { return f.r.Buffered() > 0 }

func eofRemainder(partial []byte, err error) ([]byte, error) {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return partial, nil
	}
	if errors.Is(err, io.EOF) && len(partial) == 0 {
		return nil, io.EOF
	}
	return nil, err
}
