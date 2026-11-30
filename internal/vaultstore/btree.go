package vaultstore

import (
	f "bei3mat6.mygo/internal/vaultformat"
	"sort"
)

const catalogFanout = 64
const catalogMaxLevel = 16

var catalogEnd = f.ID{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}

func catalogKind(level uint32) f.Kind {
	if level == 0 {
		return f.CatalogLeaf
	}
	return f.CatalogGroup
}
func catalogSearch(refs []f.Ref, key f.ID) int {
	return sort.Search(len(refs), func(i int) bool { return compareID(refs[i].Object, key) >= 0 })
}

func readCatalog(d disk, c *f.Cipher, h head, ref f.Ref, level uint32, lower f.ID) (node, error) {
	n, err := readNode(d, c, h, ref)
	if err != nil {
		return node{}, err
	}
	if level > catalogMaxLevel || n.ordinal != level || n.kind != catalogKind(level) || compareID(ref.Object, lower) <= 0 || (len(n.refs) > 0 && compareID(n.refs[0].Object, lower) <= 0) {
		return node{}, ErrCorrupt
	}
	return n, nil
}
func (s *Store) lookup(id f.ID) (f.Ref, error) {
	if err := s.check(false); err != nil {
		return f.Ref{}, err
	}
	if id == (f.ID{}) || len(s.root.refs) == 0 {
		return f.Ref{}, ErrNotFound
	}
	ref, level, lower := s.root.refs[0], s.root.ordinal, f.ID{}
	for {
		n, err := readCatalog(s.d, s.c, s.h, ref, level, lower)
		if err != nil {
			return f.Ref{}, err
		}
		i := catalogSearch(n.refs, id)
		if level == 0 {
			if i == len(n.refs) || n.refs[i].Object != id {
				return f.Ref{}, ErrNotFound
			}
			return n.refs[i], nil
		}
		if i == len(n.refs) {
			return f.Ref{}, ErrCorrupt
		}
		if i > 0 {
			lower = n.refs[i-1].Object
		}
		ref = n.refs[i]
		level--
	}
}

type catalogChange struct {
	id    f.ID
	value *f.Ref
}

// Rewrite each touched node once. A split preserves the old upper fence on
// the right side, keeping unchanged siblings valid by reference.
func (s *Store) rewriteCatalog(w *appendWriter, old *f.Ref, level uint32, lower, upper f.ID, edits []catalogChange) ([]f.Ref, error) {
	var refs []f.Ref
	if old != nil {
		n, err := readCatalog(s.d, s.c, s.h, *old, level, lower)
		if err != nil {
			return nil, err
		}
		refs = n.refs
	}
	if level == 0 {
		merged := make([]f.Ref, 0, len(refs)+len(edits))
		i, j := 0, 0
		for i < len(refs) || j < len(edits) {
			if j == len(edits) || i < len(refs) && compareID(refs[i].Object, edits[j].id) < 0 {
				merged = append(merged, refs[i])
				i++
				continue
			}
			if i < len(refs) && refs[i].Object == edits[j].id {
				i++
			}
			if edits[j].value != nil {
				merged = append(merged, *edits[j].value)
			}
			j++
		}
		refs = merged
	} else {
		next := make([]f.Ref, 0, len(refs))
		i := 0
		for _, r := range refs {
			j := i + sort.Search(len(edits)-i, func(k int) bool { return compareID(edits[i+k].id, r.Object) > 0 })
			if i == j {
				next = append(next, r)
			} else {
				sub, err := s.rewriteCatalog(w, &r, level-1, lower, r.Object, edits[i:j])
				if err != nil {
					return nil, err
				}
				next = append(next, sub...)
			}
			i = j
			lower = r.Object
		}
		if i != len(edits) {
			return nil, ErrCorrupt
		}
		refs = next
	}
	return writeCatalogLevel(w, level, upper, refs)
}
func writeCatalogLevel(w *appendWriter, level uint32, upper f.ID, refs []f.Ref) ([]f.Ref, error) {
	if level > catalogMaxLevel {
		return nil, ErrCorrupt
	}
	pages := max(1, (len(refs)+catalogFanout-1)/catalogFanout)
	out := make([]f.Ref, 0, pages)
	for i := 0; i < pages; i++ {
		take := (len(refs) + pages - i - 1) / (pages - i)
		fence := upper
		if i < pages-1 {
			fence = refs[take-1].Object
		}
		ref, err := w.node(node{kind: catalogKind(level), object: fence, ordinal: level, refs: refs[:take]})
		if err != nil {
			return nil, err
		}
		out = append(out, ref)
		refs = refs[take:]
	}
	return out, nil
}
func (s *Store) publishCatalog(w *appendWriter, edits []catalogChange, counts Counts, operation f.ID, state maintenance) error {
	root := s.root
	root.revision++
	root.counts = counts
	var old *f.Ref
	if len(root.refs) > 0 {
		old = &root.refs[0]
	}
	refs, err := s.rewriteCatalog(w, old, root.ordinal, f.ID{}, catalogEnd, edits)
	if err != nil {
		return err
	}
	for len(refs) > 1 {
		root.ordinal++
		refs, err = writeCatalogLevel(w, root.ordinal, catalogEnd, refs)
		if err != nil {
			return err
		}
	}
	root.refs = refs
	r, err := w.node(root)
	if err != nil {
		return err
	}
	h := s.h
	h.physical = 1 - h.physical
	h.seq++
	h.revision++
	h.root = r
	h.operation = operation
	h.state = state
	h.end, err = w.finish()
	if err != nil {
		return err
	}
	if err = s.writeHead(h); err != nil {
		return err
	}
	s.h, s.root = h, root
	s.health = Health{RecoveryEnabled: h.recovery.ID != (f.ID{}), Sequence: h.seq, Revision: h.revision, NeedsRecovery: state != ready}
	return nil
}
