package vaultstore

import (
	"bei3mat6.mygo/internal/securemem"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"io"
	"math"
	"path/filepath"
	"unicode/utf8"

	f "bei3mat6.mygo/internal/vaultformat"
)

// LockedFile separates bounded, password-free head inspection from Unlock.
// The same native handle/lock is retained, eliminating a reopen race.
type LockedFile struct {
	d        disk
	selected selection
	writable bool
}

func Open(path string, writable bool) (*LockedFile, error) {
	d, err := openOwned(path, false, writable)
	if err != nil {
		return nil, err
	}
	sel, err := inspect(d)
	if err != nil {
		d.Close()
		return nil, err
	}
	return &LockedFile{d: d, selected: sel, writable: writable}, nil
}
func (l *LockedFile) Health() Health { return l.selected.health }
func (l *LockedFile) Close() error {
	if l.d == nil {
		return nil
	}
	err := l.d.Close()
	l.d = nil
	return err
}
func (l *LockedFile) Unlock(password []byte) (*Store, error) {
	if l.d == nil {
		return nil, f.ErrClosed
	}
	key, err := l.selected.authenticate(password)
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	h := l.selected.heads[l.selected.selected]
	s := &Store{h: h, writable: l.writable, health: l.selected.health}
	if err = s.installKey(key); err != nil {
		return nil, err
	}
	root, err := readNode(l.d, s.c, h, h.root)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.d, s.root = l.d, root
	l.d = nil
	return s, nil
}

// Store is single-owner. Payloads remain opaque here: business DTO validation
// belongs to the worker/parser interface before mutations reach this module.
type Store struct {
	d        disk
	key      *securemem.Secret
	ownsKey  bool
	c        *f.Cipher
	h        head
	root     node
	writable bool
	health   Health
}

func (s *Store) Health() Health      { return s.health }
func (s *Store) Revision() uint64    { return s.h.revision }
func (s *Store) LastOperation() f.ID { return s.h.operation }
func (s *Store) Writable() bool      { return s.writable && s.d != nil && !s.health.NeedsRecovery }
func (s *Store) Close() error {
	if s.c != nil {
		s.c.Close()
	}
	if s.ownsKey {
		s.key.Close()
	}
	s.key = nil
	if s.d == nil {
		return nil
	}
	err := s.d.Close()
	s.d = nil
	return err
}

func (s *Store) installKey(key f.RootKey) error {
	defer clear(key[:])
	k, err := securemem.New(key[:])
	if err != nil {
		return err
	}
	s.key, s.ownsKey = k, true
	s.c = f.NewCipherWithKey(k, s.h.identity)
	return nil
}
func (s *Store) withKey(fn func(*f.RootKey) error) error {
	if s.key == nil {
		return f.ErrClosed
	}
	return s.key.WithBytes(func(b []byte) error { return fn((*f.RootKey)(b)) })
}
func (s *Store) matchesKey(key *f.RootKey) (bool, error) {
	var equal bool
	err := s.key.WithBytes(func(b []byte) error { equal = hmac.Equal(key[:], b); return nil })
	return equal, err
}
func (s *Store) check(write bool) error {
	if s.d == nil {
		return f.ErrClosed
	}
	if write && !s.writable {
		return ErrReadOnly
	}
	if write && s.health.NeedsRecovery {
		return ErrRecoveryRequired
	}
	return nil
}
func (s *Store) fail(err error) error {
	s.health.NeedsRecovery = true
	return errors.Join(ErrOutcomeUnknown, err, s.Close())
}

func newPasswordValid(raw []byte) error {
	p, err := f.PreparePassword(raw)
	if err != nil {
		return err
	}
	defer clear(p)
	if utf8.RuneCount(p) == 0 {
		return errors.New("master password cannot be empty")
	}
	return nil
}

// Create never overwrites or deletes a target, including an incomplete target.
// KDF must be explicit until minimum-device creation policy is measured.
// This is currently a synthetic-data engine: Windows new-path persistence and
// real power-loss behavior must be validated before production creation.
func Create(path string, password []byte, kdf uint16) (*Store, error) {
	if err := newPasswordValid(password); err != nil {
		return nil, err
	}
	if kdf != 1 && kdf != 2 {
		return nil, ErrUnsupported
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	var key f.RootKey
	if _, err = rand.Read(key[:]); err != nil {
		return nil, err
	}
	defer clear(key[:])
	h := head{state: initializing, seq: 1, revision: 1}
	for _, id := range []*f.ID{&h.instance, &h.identity.Vault, &h.identity.Epoch, &h.identity.Salt, &h.operation, &h.root.Object} {
		if *id, err = newID(); err != nil {
			return nil, err
		}
	}
	h.slot, err = f.WrapPassword(password, key, h.identity, kdf)
	if err != nil {
		return nil, err
	}
	d, err := openOwned(path, true, true)
	if err != nil {
		return nil, err
	}
	s := &Store{d: d, h: h, writable: true}
	if err = s.installKey(key); err != nil {
		d.Close()
		return nil, err
	}
	w := appendWriter{s: s, c: s.c, epoch: h.identity.Epoch, at: f.BodyStart}
	root := node{kind: f.RootMeta, object: h.root.Object, revision: 1}
	for _, system := range []*f.ID{&root.systems.Settings, &root.systems.Drafts} {
		*system, err = newID()
		if err != nil {
			s.Close()
			return nil, err
		}
	}
	if !root.systems.valid(root.object) {
		s.Close()
		return nil, ErrCorrupt
	}
	h.root, err = w.node(root)
	if err != nil {
		s.Close()
		return nil, err
	}
	h.end, err = w.finish()
	if err != nil {
		s.Close()
		return nil, err
	}
	if err = s.writeHead(h); err != nil {
		return nil, err
	}
	h.physical, h.seq, h.state = 1, 2, ready
	if err = s.writeHead(h); err != nil {
		return nil, err
	}
	if err = syncParent(path); err != nil {
		return nil, s.fail(err)
	}
	s.h, s.root = h, root
	if err = s.reload(password); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

type appendWriter struct {
	s     *Store
	c     *f.Cipher
	epoch f.ID
	at    uint64
}

func (s *Store) writer(c *f.Cipher, epoch f.ID) (*appendWriter, error) {
	stat, err := s.d.Stat()
	if err != nil {
		return nil, err
	}
	if stat.Size() < 0 {
		return nil, ErrCorrupt
	}
	end := max(uint64(stat.Size()), s.h.end)
	if end > math.MaxInt64-alignment {
		return nil, ErrCorrupt
	}
	return &appendWriter{s: s, c: c, epoch: epoch, at: (end + alignment - 1) &^ (uint64(alignment) - 1)}, nil
}
func (w *appendWriter) frame(id f.ID, p f.Purpose, k f.Kind, index uint32, b []byte) (f.Ref, error) {
	r, sealed, err := w.c.Seal(id, p, k, index, b)
	if err != nil {
		return r, err
	}
	if w.at > math.MaxInt64-uint64(len(sealed)) {
		return f.Ref{}, ErrCorrupt
	}
	r.Offset = w.at
	if err = writeFullAt(w.s.d, sealed, int64(w.at)); err != nil {
		return f.Ref{}, w.s.fail(err)
	}
	w.at += uint64(len(sealed))
	return r, nil
}
func (w *appendWriter) entry(id f.ID, summary, body []byte) (f.Ref, error) {
	r, a, b, err := w.c.SealEntry(id, summary, body)
	if err != nil {
		return r, err
	}
	if w.at > math.MaxInt64-uint64(len(a)+len(b)) {
		return r, ErrCorrupt
	}
	r.Offset = w.at + uint64(len(a))
	if err = writeFullAt(w.s.d, a, int64(w.at)); err == nil {
		err = writeFullAt(w.s.d, b, int64(r.Offset))
	}
	if err != nil {
		return r, w.s.fail(err)
	}
	w.at = r.Offset + uint64(len(b))
	return r, nil
}

func (w *appendWriter) node(n node) (f.Ref, error) {
	b, err := n.encode(w.epoch)
	if err != nil {
		return f.Ref{}, err
	}
	defer clear(b)
	return w.frame(n.object, f.Meta, n.kind, f.NoChunk, b)
}
func (w *appendWriter) finish() (uint64, error) {
	if w.at > math.MaxInt64-alignment {
		return 0, ErrCorrupt
	}
	end := (w.at + alignment - 1) &^ (uint64(alignment) - 1)
	if end > w.at {
		if err := writeFullAt(w.s.d, []byte{0}, int64(end-1)); err != nil {
			return 0, w.s.fail(err)
		}
	}
	if err := w.s.d.Sync(); err != nil {
		return 0, w.s.fail(err)
	}
	return end, nil
}
func (s *Store) writeHead(h head) error {
	var b []byte
	err := s.withKey(func(key *f.RootKey) error { var e error; b, e = h.encode(*key); return e })
	if err != nil {
		return err
	}
	off := int64(0)
	if h.physical == 1 {
		off = headB
	}
	if err = writeFullAt(s.d, b, off); err != nil {
		return s.fail(err)
	}
	if err = s.d.Sync(); err != nil {
		return s.fail(err)
	}
	return nil
}
func (s *Store) reload(password []byte) error {
	sel, err := inspect(s.d)
	if err != nil {
		return err
	}
	key, err := sel.authenticate(password)
	if err != nil {
		return err
	}
	defer clear(key[:])
	match, e := s.matchesKey(&key)
	if e != nil {
		return e
	}
	if !match {
		return ErrCorrupt
	}
	h := sel.heads[sel.selected]
	root, err := readNode(s.d, s.c, h, h.root)
	if err != nil {
		return err
	}
	s.h, s.root, s.health = h, root, sel.health
	return nil
}

func (s *Store) readLocator(r f.Ref) (node, error) {
	n, err := readNode(s.d, s.c, s.h, r)
	if err != nil {
		s.health.NeedsRecovery = true
	}
	return n, err
}

func (s *Store) publishObject(w *appendWriter, id f.ID, value *f.Ref, operation f.ID, state maintenance, summary Counts) error {
	if value != nil && (value.Object != id || !s.root.systems.accepts(id, value.Kind)) {
		return ErrConflict
	}
	old, err := s.lookup(id)
	var previous Counts
	if err == nil {
		previous, err = s.summary(old)
		if err != nil {
			return err
		}
	} else if !errors.Is(err, ErrNotFound) || value == nil {
		return err
	}
	counts, err := s.replaceCounts(s.root.counts, previous, summary)
	if err != nil {
		return err
	}
	return s.publishCatalog(w, []catalogChange{{id, value}}, counts, operation, state)
}

func (s *Store) mutation(expected uint64, operation f.ID) error {
	if err := s.check(true); err != nil {
		return err
	}
	if operation == (f.ID{}) {
		return ErrCorrupt
	}
	if expected != s.h.revision {
		return ErrConflict
	}
	if s.h.seq == math.MaxUint64 || s.h.revision == math.MaxUint64 {
		return ErrCorrupt
	}
	return nil
}

func recordPurpose(k f.Kind) (f.Purpose, error) {
	switch k {
	case f.EntryRecord, f.SettingsRecord:
		return f.Record, nil
	case f.DraftRecord:
		return f.Draft, nil
	}
	return 0, ErrUnsupported
}

// PutRecord accepts only already-validated, codec-neutral business bytes.
func (s *Store) PutRecord(id f.ID, kind f.Kind, payload []byte, expected uint64, operation f.ID) error {
	return s.putRecord(id, kind, nil, payload, expected, operation)
}

func (s *Store) PutEntry(id f.ID, summary, payload []byte, expected uint64, operation f.ID) error {
	return s.putRecord(id, f.EntryRecord, summary, payload, expected, operation)
}
func (s *Store) putRecord(id f.ID, kind f.Kind, summary, payload []byte, expected uint64, operation f.ID) error {
	if err := s.mutation(expected, operation); err != nil {
		return err
	}
	p, err := recordPurpose(kind)
	if !s.root.systems.accepts(id, kind) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	old, err := s.lookup(id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if err == nil && old.Kind != kind {
		return ErrConflict
	}
	w, err := s.writer(s.c, s.h.identity.Epoch)
	if err != nil {
		return err
	}
	wrapped, err := f.WrapRecord(payload)
	if err != nil {
		return err
	}
	defer clear(wrapped)
	var r f.Ref
	if kind == f.EntryRecord {
		r, err = w.entry(id, summary, wrapped)
	} else {
		r, err = w.frame(id, p, kind, f.NoChunk, wrapped)
	}
	if err != nil {
		return err
	}
	return s.publishObject(w, id, &r, operation, ready, countRef(r))
}
func (s *Store) ReadRecord(id f.ID) ([]byte, error) {
	r, err := s.lookup(id)
	if err != nil {
		return nil, err
	}
	if _, err = recordPurpose(r.Kind); err != nil {
		return nil, err
	}
	wrapped, err := readFrame(s.d, s.c, s.h, r)
	if err != nil {
		return nil, err
	}
	defer clear(wrapped)
	p, err := f.UnwrapRecord(wrapped)
	if err != nil {
		s.health.NeedsRecovery = true
		return nil, err
	}
	return append([]byte(nil), p...), nil
}
func (s *Store) Delete(id f.ID, expected uint64, operation f.ID) error {
	if err := s.mutation(expected, operation); err != nil {
		return err
	}
	r, err := s.lookup(id)
	if err != nil {
		return err
	}
	if r.Kind == f.RecoveryEvent {
		return ErrUnsupported
	}
	w, err := s.writer(s.c, s.h.identity.Epoch)
	if err != nil {
		return err
	}
	return s.publishObject(w, id, nil, operation, ready, Counts{})
}

// PutBlob streams the exact declared size; original bytes never go to a temp
// file. Input failure leaves an unreachable encrypted tail and the old root.
func (s *Store) PutBlob(id f.ID, src io.Reader, size uint64, expected uint64, operation f.ID) error {
	if err := s.CheckBlobWrite(id, size, expected, operation); err != nil {
		return err
	}
	w, err := s.writer(s.c, s.h.identity.Epoch)
	if err != nil {
		return err
	}
	r, counts, err := writeBlob(w, id, src, size)
	if err != nil {
		return err
	}
	return s.publishObject(w, id, &r, operation, ready, counts)
}

// CheckBlobWrite performs the same preconditions before an IPC stream is
// accepted. The single-owner writer checks them again inside PutBlob.
func (s *Store) CheckBlobWrite(id f.ID, size uint64, expected uint64, operation f.ID) error {
	if err := s.mutation(expected, operation); err != nil {
		return err
	}
	if size > maxBlob || id == (f.ID{}) || !s.root.systems.accepts(id, f.BlobMeta) {
		return ErrCorrupt
	}
	old, err := s.lookup(id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if err == nil && old.Kind != f.BlobMeta {
		return ErrConflict
	}
	return nil
}
func writeBlob(w *appendWriter, id f.ID, src io.Reader, size uint64) (result f.Ref, counts Counts, err error) {
	blob := node{kind: f.BlobMeta, object: id, total: size, chunks: uint32((size + f.MaxPayload - 1) / f.MaxPayload)}
	buf := make([]byte, f.MaxPayload)
	defer clear(buf)
	for mapIndex := uint32(0); mapIndex < (blob.chunks+255)/256; mapIndex++ {
		mapID, err := newID()
		if err != nil {
			return result, counts, err
		}
		m := node{kind: f.ChunkMap, object: mapID, ordinal: mapIndex}
		for j := mapIndex * 256; j < min(blob.chunks, (mapIndex+1)*256); j++ {
			length := min(uint64(f.MaxPayload), size-uint64(j)*f.MaxPayload)
			if _, err = io.ReadFull(src, buf[:length]); err != nil {
				return result, counts, err
			}
			r, err := w.frame(id, f.Chunk, f.BlobChunk, j, buf[:length])
			clear(buf[:length])
			if err != nil {
				return result, counts, err
			}
			m.refs = append(m.refs, r)
		}
		r, err := w.node(m)
		if err != nil {
			return result, counts, err
		}
		blob.refs = append(blob.refs, r)
	}
	// Do not treat a declared size as proof of source EOF.
	var extra [1]byte
	n, err := io.ReadFull(src, extra[:])
	if n != 0 {
		return result, counts, ErrCorrupt
	}
	if err != io.EOF {
		return result, counts, errors.Join(ErrCorrupt, err)
	}
	r, err := w.node(blob)
	if err != nil {
		return result, counts, err
	}
	return r, Counts{Blobs: 1, BlobBytes: size, BlobChunks: uint64(blob.chunks)}, nil
}

func (s *Store) blob(id f.ID) (node, error) {
	r, err := s.lookup(id)
	if err != nil {
		return node{}, err
	}
	if r.Kind != f.BlobMeta {
		return node{}, ErrUnsupported
	}
	return s.readLocator(r)
}
func (s *Store) BlobSize(id f.ID) (uint64, error) { n, err := s.blob(id); return n.total, err }
func loadChunkMap(d disk, c *f.Cipher, h head, blob node, index uint32) (node, error) {
	if index >= uint32(len(blob.refs)) {
		return node{}, ErrCorrupt
	}
	m, err := readNode(d, c, h, blob.refs[index])
	if err != nil {
		return m, err
	}
	if m.ordinal != index || uint32(len(m.refs)) != min(uint32(256), blob.chunks-index*256) {
		return m, ErrCorrupt
	}
	for _, r := range m.refs {
		want := uint32(min(uint64(f.MaxPayload), blob.total-uint64(r.Index)*f.MaxPayload))
		if r.Object != blob.object || r.ValidLen != want {
			return m, ErrCorrupt
		}
	}
	return m, nil
}

// ReadBlobAt authenticates all requested chunks before writing dst. A failure
// returns no plaintext; memory and I/O stay bounded to <=2 MiB plus two chunks.
func (s *Store) ReadBlobAt(id f.ID, dst []byte, offset uint64) (int, error) {
	if len(dst) > 2*f.MaxPayload {
		return 0, ErrCorrupt
	}
	blob, err := s.blob(id)
	if err != nil {
		return 0, err
	}
	if offset > blob.total {
		return 0, io.EOF
	}
	if len(dst) == 0 {
		return 0, nil
	}
	if offset == blob.total {
		return 0, io.EOF
	}
	n := min(uint64(len(dst)), blob.total-offset)
	result := make([]byte, n)
	defer clear(result)
	for done := uint64(0); done < n; {
		position := offset + done
		index := uint32(position / f.MaxPayload)
		m, err := loadChunkMap(s.d, s.c, s.h, blob, index/256)
		if err != nil {
			s.health.NeedsRecovery = true
			return 0, err
		}
		p, err := readFrame(s.d, s.c, s.h, m.refs[index%256])
		if err != nil {
			return 0, err
		}
		start := position % f.MaxPayload
		count := min(n-done, uint64(len(p))-start)
		copy(result[done:done+count], p[start:start+count])
		clear(p)
		done += count
	}
	copy(dst, result)
	if n < uint64(len(dst)) {
		return int(n), io.EOF
	}
	return int(n), nil
}

func (s *Store) KDFProfile() uint16 { return s.h.slot.KDF }
