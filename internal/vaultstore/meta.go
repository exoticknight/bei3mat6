package vaultstore

import (
	"bytes"
	"crypto/rand"
	"io"

	f "bei3mat6.mygo/internal/vaultformat"
)

const maxBlob = uint64(64) << 30

// Fixed authenticated locator schema; never accepts strings, business codec
// data, recursive containers, or untrusted parser-supplied physical offsets.
type node struct {
	kind     f.Kind
	object   f.ID
	revision uint64 // root only; immutable descendants may span revisions
	ordinal  uint32 // group byte, leaf two-byte shard, or chunk-map ordinal
	total    uint64 // BlobMeta only
	chunks   uint32 // BlobMeta only
	refs     []f.Ref
	counts   Counts
	systems  SystemIDs
}

func newID() (f.ID, error) { var id f.ID; _, err := rand.Read(id[:]); return id, err }
func (n node) encode(epoch f.ID) ([]byte, error) {
	if len(n.refs) > 256 {
		return nil, ErrCorrupt
	}
	b := make([]byte, 256+f.RefSize*len(n.refs))
	copy(b, "B3META05")
	put16(b, 8, uint16(n.kind))
	put32(b, 12, uint32(len(n.refs)))
	put64(b, 16, n.revision)
	copy(b[24:40], epoch[:])
	copy(b[40:56], n.object[:])
	put64(b, 56, n.total)
	put32(b, 64, n.ordinal)
	put32(b, 68, n.chunks)
	for j, v := range n.counts.fields() {
		put64(b, 72+j*8, v)
	}
	copy(b[136:152], n.systems.Settings[:])
	copy(b[152:168], n.systems.Drafts[:])
	copy(b[168:184], n.systems.Index[:])
	for j, r := range n.refs {
		v, err := r.MarshalBinary()
		if err != nil {
			return nil, err
		}
		copy(b[256+j*f.RefSize:], v)
	}
	return b, nil
}

func decodeNode(b []byte, r f.Ref, h head, size uint64) (node, error) {
	var n node
	if len(b) < 256 || len(b) > 256+256*f.RefSize || string(b[:8]) != "B3META05" || get16(b, 8) != uint16(r.Kind) || !zero(b[10:12]) || !zero(b[184:256]) || !bytes.Equal(b[24:40], h.identity.Epoch[:]) || !bytes.Equal(b[40:56], r.Object[:]) {
		return n, ErrCorrupt
	}
	count := get32(b, 12)
	if count > 256 || len(b) != 256+int(count)*f.RefSize {
		return n, ErrCorrupt
	}
	n = node{kind: r.Kind, object: r.Object, revision: get64(b, 16), total: get64(b, 56), ordinal: get32(b, 64), chunks: get32(b, 68)}
	var totals [8]uint64
	for j := range totals {
		totals[j] = get64(b, 72+j*8)
	}
	n.counts = countsFrom(totals)
	copy(n.systems.Settings[:], b[136:152])
	copy(n.systems.Drafts[:], b[152:168])
	copy(n.systems.Index[:], b[168:184])
	if n.kind == f.RootMeta {
		if !n.systems.valid(n.object) {
			return n, ErrCorrupt
		}
	} else if n.systems != (SystemIDs{}) {
		return n, ErrCorrupt
	}
	if n.counts.Indexes != 0 || n.kind != f.RootMeta && n.counts != (Counts{}) {
		return n, ErrCorrupt
	}
	if n.kind == f.RootMeta {
		if n.revision != h.revision || n.ordinal > catalogMaxLevel || count > 1 || (count == 0 && n.ordinal != 0) {
			return n, ErrCorrupt
		}
	} else if n.revision != 0 {
		return n, ErrCorrupt
	}
	if n.kind != f.BlobMeta && (n.total != 0 || n.chunks != 0) {
		return n, ErrCorrupt
	}
	if n.kind == f.BlobMeta {
		if n.ordinal != 0 || n.total > maxBlob || uint64(n.chunks) != (n.total+f.MaxPayload-1)/f.MaxPayload || count != (n.chunks+255)/256 {
			return n, ErrCorrupt
		}
	}
	for j := uint32(0); j < count; j++ {
		child, err := f.ParseRef(b[256+int(j)*f.RefSize : 256+int(j+1)*f.RefSize])
		if err != nil {
			return n, ErrCorrupt
		}
		if err = child.ValidateRange(h.end, size); err != nil {
			return n, err
		}
		if (n.kind == f.RootMeta || n.kind == f.CatalogGroup || n.kind == f.CatalogLeaf) && child.Offset >= r.Offset {
			return n, ErrCorrupt
		}
		switch n.kind {
		case f.RootMeta:
			if child.Purpose != f.Meta || child.Object != catalogEnd || child.Kind != catalogKind(n.ordinal) {
				return n, ErrCorrupt
			}
		case f.CatalogGroup:
			if n.ordinal == 0 || n.ordinal > catalogMaxLevel || count > catalogFanout || child.Purpose != f.Meta || child.Kind != catalogKind(n.ordinal-1) || (j > 0 && compareID(n.refs[j-1].Object, child.Object) >= 0) || (j == count-1 && child.Object != n.object) {
				return n, ErrCorrupt
			}
		case f.CatalogLeaf:
			if n.ordinal != 0 || count > catalogFanout || !objectRef(child) || compareID(child.Object, n.object) > 0 || (j > 0 && compareID(n.refs[j-1].Object, child.Object) >= 0) {
				return n, ErrCorrupt
			}
		case f.BlobMeta:
			if child.Purpose != f.Meta || child.Kind != f.ChunkMap {
				return n, ErrCorrupt
			}
		case f.ChunkMap:
			if n.ordinal >= 256 || count == 0 || child.Purpose != f.Chunk || child.Kind != f.BlobChunk || child.Index != n.ordinal*256+j {
				return n, ErrCorrupt
			}
		default:
			return n, ErrCorrupt
		}
		n.refs = append(n.refs, child)
	}
	if (n.kind == f.CatalogGroup && count == 0) || (n.kind == f.CatalogLeaf && n.ordinal != 0) {
		return n, ErrCorrupt
	}
	return n, nil
}

func objectRef(r f.Ref) bool {
	if r.Kind == f.EntryRecord && r.SummaryLen == 0 {
		return false
	}
	return r.Purpose == f.Record && (r.Kind == f.EntryRecord || r.Kind == f.SettingsRecord || r.Kind == f.RecoveryEvent) || r.Purpose == f.Draft && r.Kind == f.DraftRecord || r.Purpose == f.Meta && r.Kind == f.BlobMeta
}

func readFrame(d disk, c *f.Cipher, h head, r f.Ref) ([]byte, error) {
	stat, err := d.Stat()
	if err != nil {
		return nil, err
	}
	if stat.Size() < 0 {
		return nil, ErrCorrupt
	}
	if err = r.ValidateRange(h.end, uint64(stat.Size())); err != nil {
		return nil, err
	}
	b := make([]byte, r.CipherLen)
	if _, err = io.ReadFull(io.NewSectionReader(d, int64(r.Offset), int64(r.CipherLen)), b); err != nil {
		return nil, err
	}
	return c.Open(r, b)
}

func readNode(d disk, c *f.Cipher, h head, r f.Ref) (node, error) {
	if r.Purpose != f.Meta {
		return node{}, ErrCorrupt
	}
	b, err := readFrame(d, c, h, r)
	if err != nil {
		return node{}, err
	}
	defer clear(b)
	stat, err := d.Stat()
	if err != nil {
		return node{}, err
	}
	if stat.Size() < 0 {
		return node{}, ErrCorrupt
	}
	return decodeNode(b, r, h, uint64(stat.Size()))
}
