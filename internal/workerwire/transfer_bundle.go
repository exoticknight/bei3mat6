package workerwire

// TransferBundle is the bounded, process-local envelope for attachment-aware
// exchange. Entry documents remain opaque to the key worker.
type TransferBlob struct {
	ID   ID
	Data []byte
}

// OnePuxReport contains only aggregate facts about the source and mapping.
// A leading fixed header keeps secrets and arbitrary strings out of diagnostics.
type OnePuxReport struct {
	DeclaredFiles, MissingFiles, Unsupported, DowngradedItems, Reformatted, History uint32
	Unversioned                                                                     uint32
}

func PackOnePux(entries []byte, blobs []TransferBlob, report OnePuxReport) ([]byte, error) {
	const header = 7 * 4
	bundle, err := PackTransferBundle(entries, blobs)
	if err != nil {
		return nil, err
	}
	defer clear(bundle)
	if len(bundle) > MaxTransfer-header {
		return nil, ErrProtocol
	}
	e := Encoder{Data: make([]byte, 0, header+len(bundle))}
	for _, n := range []uint32{report.DeclaredFiles, report.MissingFiles, report.Unsupported, report.DowngradedItems, report.Reformatted, report.History, report.Unversioned} {
		e.U32(n)
	}
	return append(e.Data, bundle...), nil
}

func UnpackOnePux(raw []byte) ([]byte, []TransferBlob, OnePuxReport, error) {
	d := Decoder{Data: raw}
	r := OnePuxReport{d.U32(), d.U32(), d.U32(), d.U32(), d.U32(), d.U32(), d.U32()}
	if d.Err != nil || len(raw) > MaxTransfer || r.MissingFiles > r.DeclaredFiles || r.Unversioned > 1 {
		return nil, nil, r, ErrProtocol
	}
	entries, blobs, err := UnpackTransferBundle(d.Data)
	return entries, blobs, r, err
}

func PackTransferBundle(entries []byte, blobs []TransferBlob) ([]byte, error) {
	if len(entries) == 0 || len(entries) > MaxTransfer-8 || len(blobs) > MaxTransferEntries {
		return nil, ErrProtocol
	}
	total := 8 + len(entries)
	seen := make(map[ID]bool, len(blobs))
	for _, b := range blobs {
		if b.ID == (ID{}) || seen[b.ID] || len(b.Data) > MaxTransfer-total-20 {
			return nil, ErrProtocol
		}
		seen[b.ID] = true
		total += 20 + len(b.Data)
	}
	e := Encoder{Data: make([]byte, 0, total)}
	e.Bytes(entries)
	e.U32(uint32(len(blobs)))
	for _, b := range blobs {
		e.ID(b.ID)
		e.Bytes(b.Data)
	}
	return e.Data, nil
}

func UnpackTransferBundle(raw []byte) ([]byte, []TransferBlob, error) {
	if len(raw) > MaxTransfer {
		return nil, nil, ErrProtocol
	}
	d := Decoder{Data: raw}
	entries, n := d.Bytes(MaxTransfer), d.U32()
	if len(entries) == 0 || n > MaxTransferEntries || int(n) > len(d.Data)/20 {
		return nil, nil, ErrProtocol
	}
	seen := make(map[ID]bool, n)
	blobs := make([]TransferBlob, 0, n)
	for i := uint32(0); i < n; i++ {
		id, data := d.ID(), d.Bytes(MaxTransfer)
		if d.Err != nil || id == (ID{}) || seen[id] {
			return nil, nil, ErrProtocol
		}
		seen[id] = true
		blobs = append(blobs, TransferBlob{id, data})
	}
	return entries, blobs, d.Done()
}
