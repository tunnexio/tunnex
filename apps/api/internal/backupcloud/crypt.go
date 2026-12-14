// Package backupcloud copies verified backups to cloud object storage
// (BKP-UX-2): the destination setting, the client-side encryption, and the
// upload, fetch, list and prune operations backupctl runs for the host.
package backupcloud

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
)

// BKP-UX-2 D6. Every object is encrypted before it leaves the server:
//
//	cloud key  = HKDF-SHA256(master key, no salt, "tunnex backup cloud v1")
//	key|commit = HKDF-SHA256(cloud key, salt, "tunnex backup object v1" | 0x00 | object name), 64 bytes
//	header     = "TNXBKP\x00\x01" | salt (32 random bytes) | chunk size (uint32) | commit (32)
//	chunk i    = AES-256-GCM(key, nonce = 0x00000000 | uint64 i, plaintext, aad = header | final flag)
//
// The object name is bound into the key, the last chunk carries the final
// flag. The commitment is the per-object key check: it depends on the random
// salt, so it identifies no key across objects. A copy whose commitment does
// not match was made with another key (or renamed); one whose commitment
// matches and does not decrypt is damaged.

const (
	magic = "TNXBKP\x00\x01"
	// ChunkSize is the plaintext size of one encrypted chunk.
	ChunkSize  = 1 << 20
	saltSize   = 32
	tagSize    = 16
	commitSize = 32
	headerSize = len(magic) + saltSize + 4 + commitSize
	minChunk   = 16
	maxChunk   = 16 << 20
	hkdfInfo   = "tunnex backup object v1\x00"
	cloudInfo  = "tunnex backup cloud v1"
)

var (
	// ErrKeyMismatch: the first chunk does not authenticate under this master
	// key (the wrong key, or a renamed object).
	ErrKeyMismatch = errors.New("backupcloud: this server's master key does not open this copy")
	// ErrIntegrity: the copy is damaged, truncated, reordered or has data after its end.
	ErrIntegrity = errors.New("backupcloud: the copy is damaged or incomplete")
)

// EncryptedSize is the exact size of the object for a plaintext of n bytes.
func EncryptedSize(n int64) int64 { return encryptedSizeChunked(n, ChunkSize) }

func encryptedSizeChunked(n int64, chunk int) int64 {
	chunks := (n + int64(chunk) - 1) / int64(chunk)
	if chunks == 0 {
		chunks = 1
	}
	return int64(headerSize) + n + chunks*tagSize
}

// cloudSubkey separates the cloud copies' key from every other use of the
// master key (the sealer uses the master key itself).
func cloudSubkey(master []byte) ([]byte, error) {
	if len(master) != 32 {
		return nil, errors.New("backupcloud: master key must be 32 bytes")
	}
	return hkdf.Key(sha256.New, master, nil, cloudInfo, 32)
}

func objectAEAD(master []byte, salt []byte, name string) (cipher.AEAD, []byte, error) {
	sub, err := cloudSubkey(master)
	if err != nil {
		return nil, nil, err
	}
	defer clear(sub)
	okm, err := hkdf.Key(sha256.New, sub, salt, hkdfInfo+name, 32+commitSize)
	if err != nil {
		return nil, nil, err
	}
	defer clear(okm[:32])
	block, err := aes.NewCipher(okm[:32])
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	return aead, bytes.Clone(okm[32:]), err
}

func nonce(i uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], i)
	return n
}

func aad(header []byte, final bool) []byte {
	out := make([]byte, len(header)+1)
	copy(out, header)
	if final {
		out[len(header)] = 1
	}
	return out
}

// Encrypt writes the encrypted form of r to w and returns the bytes written.
// At most two chunks are in memory.
func Encrypt(w io.Writer, r io.Reader, master []byte, name string) (int64, error) {
	return encryptChunked(w, r, master, name, ChunkSize)
}

func encryptChunked(w io.Writer, r io.Reader, master []byte, name string, chunk int) (int64, error) {
	header := make([]byte, headerSize)
	copy(header, magic)
	if _, err := rand.Read(header[len(magic) : len(magic)+saltSize]); err != nil {
		return 0, err
	}
	binary.BigEndian.PutUint32(header[len(magic)+saltSize:], uint32(chunk))
	aead, commit, err := objectAEAD(master, header[len(magic):len(magic)+saltSize], name)
	if err != nil {
		return 0, err
	}
	copy(header[len(magic)+saltSize+4:], commit)
	written, err := w.Write(header)
	total := int64(written)
	if err != nil {
		return total, err
	}
	cur, next := make([]byte, chunk), make([]byte, chunk)
	out := make([]byte, 0, chunk+tagSize)
	n, err := io.ReadFull(r, cur)
	short := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	if err != nil && !short {
		return total, err
	}
	for i := uint64(0); ; i++ {
		final := short
		var m int
		if !final {
			// Look ahead: a full chunk is the last one when nothing follows it.
			m, err = io.ReadFull(r, next)
			short = errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
			if err != nil && !short {
				return total, err
			}
			final = short && m == 0
		}
		out = aead.Seal(out[:0], nonce(i), cur[:n], aad(header, final))
		written, err = w.Write(out)
		total += int64(written)
		if err != nil {
			return total, err
		}
		if final {
			return total, nil
		}
		cur, next = next, cur
		n = m
	}
}

type decrypter struct {
	r      *bufio.Reader
	master []byte
	name   string
	aead   cipher.AEAD
	header []byte
	chunk  int
	index  uint64
	buf    []byte
	plain  []byte
	done   bool
	err    error
}

// Decrypt returns a reader of the plaintext of an encrypted object. A chunk's
// plaintext is returned only after it authenticated; any damage ends the
// stream with ErrIntegrity, a key that does not open the first chunk with
// ErrKeyMismatch.
func Decrypt(r io.Reader, master []byte, name string) io.Reader {
	return &decrypter{r: bufio.NewReaderSize(r, 64<<10), master: master, name: name}
}

func (d *decrypter) Read(p []byte) (int, error) {
	for len(d.plain) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			return 0, io.EOF
		}
		d.err = d.next()
	}
	n := copy(p, d.plain)
	d.plain = d.plain[n:]
	return n, nil
}

// eof reports a read that ended because the stream ended, not because the
// source failed. A source failure is passed through as it is (BKP-UX-2 F6).
func eof(err error) bool { return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) }

func (d *decrypter) next() error {
	if d.aead == nil {
		header := make([]byte, headerSize)
		if _, err := io.ReadFull(d.r, header); err != nil {
			if eof(err) {
				return ErrIntegrity
			}
			return err
		}
		if string(header[:len(magic)]) != magic {
			return ErrIntegrity
		}
		chunk := int(binary.BigEndian.Uint32(header[len(magic)+saltSize:]))
		if chunk < minChunk || chunk > maxChunk {
			return ErrIntegrity
		}
		aead, commit, err := objectAEAD(d.master, header[len(magic):len(magic)+saltSize], d.name)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(commit, header[len(magic)+saltSize+4:]) != 1 {
			return ErrKeyMismatch
		}
		d.aead, d.header, d.chunk = aead, header, chunk
		d.buf = make([]byte, chunk+tagSize)
	}
	n, err := io.ReadFull(d.r, d.buf)
	last := eof(err)
	if err != nil && !last {
		return err
	}
	if !last {
		// A full chunk is the last one when nothing follows it.
		if _, perr := d.r.Peek(1); errors.Is(perr, io.EOF) {
			last = true
		} else if perr != nil {
			return perr
		}
	}
	if n < tagSize {
		return ErrIntegrity
	}
	plain, err := d.aead.Open(d.buf[:0:0], nonce(d.index), d.buf[:n], aad(d.header, last))
	if err != nil {
		return ErrIntegrity
	}
	d.index++
	d.plain = plain
	d.done = last
	return nil
}
