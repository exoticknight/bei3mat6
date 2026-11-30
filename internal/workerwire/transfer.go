package workerwire

const (
	ParserTransfer     uint16 = 20
	ParserTransferData uint16 = 21
	ParserTransferEnd  uint16 = 22
	MaxTransfer               = 64 << 20
	MaxTransferEntries        = 65536
)
