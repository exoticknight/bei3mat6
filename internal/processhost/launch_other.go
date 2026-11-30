//go:build !windows && (!darwin || !cgo)

package processhost

// No unsandboxed fallback. Target-specific containment must be implemented and
// verified before a vault worker is permitted to accept secrets there.
func EnsureParserProfile() error                      { return ErrUnsupported }
func PrepareParser(string) error                      { return ErrUnsupported }
func Start(string, bool, ...string) (*Process, error) { return nil, ErrUnsupported }
func HardenVault() error                              { return ErrUnsupported }
func IsSandboxed() bool                               { return false }

func LPACWitness() (string, func(), error) { return "", nil, ErrUnsupported }

func StartNetworkProbe(string, ...string) (*Process, error) { return nil, ErrUnsupported }
