package backupcloud

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func seal(t *testing.T, key []byte, name string, plain []byte, chunk int) []byte {
	t.Helper()
	var out bytes.Buffer
	n, err := encryptChunked(&out, bytes.NewReader(plain), key, name, chunk)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(out.Len()) {
		t.Fatalf("reported %d bytes, wrote %d", n, out.Len())
	}
	if int64(out.Len()) != encryptedSizeChunked(int64(len(plain)), chunk) {
		t.Fatalf("size %d, predicted %d", out.Len(), encryptedSizeChunked(int64(len(plain)), chunk))
	}
	return out.Bytes()
}

func open(key []byte, name string, sealed []byte) ([]byte, error) {
	return io.ReadAll(Decrypt(bytes.NewReader(sealed), key, name))
}

const dumpName = "tunnex-20261213T100000Z-scheduled.dump"

func TestEncryptRoundTripAtEveryBoundary(t *testing.T) {
	for _, size := range []int{0, 1, 63, 64, 65, 128, 129, 1000} {
		plain := bytes.Repeat([]byte("abcdefg"), size/7+1)[:size]
		sealed := seal(t, testKey(1), dumpName, plain, 64)
		if bytes.Contains(sealed, []byte("abcdefg")) && size > 0 {
			t.Fatal("plaintext visible in the object")
		}
		got, err := open(testKey(1), dumpName, sealed)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}

func TestDefaultChunkRoundTrip(t *testing.T) {
	plain := bytes.Repeat([]byte{7}, ChunkSize*2+5)
	var out bytes.Buffer
	if _, err := Encrypt(&out, bytes.NewReader(plain), testKey(2), dumpName); err != nil {
		t.Fatal(err)
	}
	if int64(out.Len()) != EncryptedSize(int64(len(plain))) {
		t.Fatal("EncryptedSize does not predict the object size")
	}
	got, err := open(testKey(2), dumpName, out.Bytes())
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal(err)
	}
}

func TestHeaderCarriesNoKeyMaterial(t *testing.T) {
	a := seal(t, testKey(3), dumpName, []byte("x"), 64)
	b := seal(t, testKey(3), dumpName, []byte("x"), 64)
	if !bytes.HasPrefix(a, []byte("TNXBKP\x00\x01")) {
		t.Fatal("magic header missing")
	}
	// A random salt per object: the same content never encrypts the same way,
	// and nothing in the header is a function of the key alone.
	if bytes.Equal(a[8:40], b[8:40]) || bytes.Equal(a, b) {
		t.Fatal("salt repeated")
	}
	// The only key-dependent header bytes are the per-object commitment,
	// derived with that object's random salt: it is not a key identifier, and
	// two objects under the same key carry unrelated values.
	if bytes.Equal(a[44:76], b[44:76]) {
		t.Fatal("commitment repeated across objects")
	}
	c := seal(t, testKey(4), dumpName, []byte("x"), 64)
	if !bytes.Equal(a[:8], c[:8]) || !bytes.Equal(a[40:44], c[40:44]) {
		t.Fatal("header differs between keys outside the salt and commitment")
	}
}

func TestTamperingIsRefused(t *testing.T) {
	plain := bytes.Repeat([]byte("0123456789"), 30) // 300 bytes: five chunks of 64
	sealed := seal(t, testKey(5), dumpName, plain, 64)
	ct := 64 + tagSize
	cases := map[string][]byte{
		"truncated at a chunk boundary": sealed[:headerSize+2*ct],
		"truncated inside a chunk":      sealed[:len(sealed)-3],
		"header only":                   sealed[:headerSize],
		"appended bytes":                append(bytes.Clone(sealed), 1, 2, 3),
		"appended chunk":                append(bytes.Clone(sealed), sealed[headerSize:headerSize+ct]...),
		"flipped ciphertext bit":        flip(sealed, headerSize+ct+5),
		"flipped salt":                  flip(sealed, 10),
		"flipped chunk size":            flip(sealed, 43),
		"bad magic":                     flip(sealed, 0),
		"other version":                 flip(sealed, 7),
	}
	reordered := bytes.Clone(sealed)
	copy(reordered[headerSize:headerSize+ct], sealed[headerSize+ct:headerSize+2*ct])
	copy(reordered[headerSize+ct:headerSize+2*ct], sealed[headerSize:headerSize+ct])
	cases["reordered chunks"] = reordered
	for name, data := range cases {
		got, err := open(testKey(5), dumpName, data)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(got) > 0 && bytes.Equal(got, plain) {
			t.Errorf("%s: whole plaintext returned", name)
		}
	}
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 0x40
	return c
}

func TestWrongKeyAndRenamedObjectAreNamed(t *testing.T) {
	sealed := seal(t, testKey(6), dumpName, []byte("database"), 64)
	if _, err := open(testKey(7), dumpName, sealed); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("wrong key: %v", err)
	}
	// The name is bound into the key: an object renamed or swapped does not open.
	if _, err := open(testKey(6), "tunnex-20261213T100000Z-manual.dump", sealed); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("renamed: %v", err)
	}
	// A replaced or damaged first chunk is integrity: the key check passed.
	other := seal(t, testKey(6), "tunnex-20261214T100000Z-scheduled.dump", []byte("database"), 64)
	replaced := append(bytes.Clone(sealed[:headerSize]), other[headerSize:]...)
	if _, err := open(testKey(6), dumpName, replaced); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("replaced first chunk: %v", err)
	}
	if _, err := open(testKey(6), dumpName, flip(sealed, headerSize+2)); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("damaged first chunk: %v", err)
	}
	// Damage after the first chunk is integrity, never "wrong key".
	long := seal(t, testKey(6), dumpName, bytes.Repeat([]byte("z"), 200), 64)
	if _, err := open(testKey(6), dumpName, flip(long, len(long)-2)); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("late damage: %v", err)
	}
	if _, err := open(testKey(6), dumpName, long[:headerSize+64+tagSize]); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("truncation after the first chunk: %v", err)
	}
}

func TestNames(t *testing.T) {
	good := []string{
		"tunnex-20261213T100000Z-manual.dump",
		"tunnex-20261213T100000Z-scheduled-2.manifest.json",
		"tunnex-20261213T100000Z-prerestore.dump",
		"tunnex-20261213T100000Z-8a3c6f1e-1d2b-4c5d-9e8f-0123456789ab.dump",
	}
	for _, n := range good {
		if !ValidName(n) {
			t.Errorf("%q refused", n)
		}
	}
	bad := []string{"", "x.dump", "../tunnex-20261213T100000Z-manual.dump", "tunnex-20261213T100000Z-manual.dump/x",
		"tunnex-20261213T100000Z-other.dump", "tunnex-20261213T100000Z-manual.sql", "tunnex-2026121T100000Z-manual.dump",
		"tunnex-20261213T100000Z-manual.dump.enc", "tunnex-20261213T100000Z-manual .dump", "tunnex-20261213T100000Z-MANUAL.dump",
		"tunnex-20261213T100000Z-manual-.dump", "tunnex-20261213T100000Z-scheduled-12345.dump"}
	for _, n := range bad {
		if ValidName(n) {
			t.Errorf("%q accepted", n)
		}
	}
	if ManifestOf("tunnex-20261213T100000Z-manual.dump") != "tunnex-20261213T100000Z-manual.manifest.json" {
		t.Fatal("manifest name")
	}
	if !IsScheduled("tunnex-20261213T100000Z-scheduled-3.dump") || IsScheduled("tunnex-20261213T100000Z-manual.dump") {
		t.Fatal("scheduled kind")
	}
}

// BKP-UX-2 F6: a read error of the source is passed through, not called damage.
type brokenAfter struct {
	data []byte
	err  error
}

func (b *brokenAfter) Read(p []byte) (int, error) {
	if len(b.data) == 0 {
		return 0, b.err
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

func TestSourceErrorsPassThrough(t *testing.T) {
	sealed := seal(t, testKey(1), dumpName, bytes.Repeat([]byte("q"), 300), 64)
	network := errors.New("connection reset")
	_, err := io.ReadAll(Decrypt(&brokenAfter{data: sealed[:headerSize+10], err: network}, testKey(1), dumpName))
	if !errors.Is(err, network) || errors.Is(err, ErrIntegrity) {
		t.Fatalf("source error: %v", err)
	}
	_, err = io.ReadAll(Decrypt(&brokenAfter{data: sealed[:20], err: network}, testKey(1), dumpName))
	if !errors.Is(err, network) {
		t.Fatalf("source error in the header: %v", err)
	}
}

// BKP-UX-2 F12: the cloud key is a subkey of the master key, not the master key.
func TestCloudKeyIsDomainSeparated(t *testing.T) {
	sub, err := cloudSubkey(testKey(1))
	if err != nil || bytes.Equal(sub, testKey(1)) || len(sub) != 32 {
		t.Fatal("cloud subkey is the master key")
	}
}
