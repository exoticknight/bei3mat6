package main

import (
	"encoding/hex"
	"sync"
	"time"
)

// secretClipboardController serializes all protected clipboard writes, timed
// clears, and session revocations under one lock. Ownership tokens and clear
// timers are assigned atomically on write success so out-of-order UI callbacks
// can never clobber a newer copy's countdown. If the OS clipboard is busy on
// lock, RevokeSession returns the non-secret ownership token so the replacement
// locked GUI process can continue bounded retry after the old GUI exits.
type secretClipboardController struct {
	mu          sync.Mutex
	generation  uint64
	activeToken [16]byte
	activeSeq   uint64
	timer       *time.Timer
	writeFn     func(string) ([16]byte, error)
	clearFn     func([16]byte, string) (bool, bool)
}

func (c *secretClipboardController) writer() func(string) ([16]byte, error) {
	if c.writeFn != nil {
		return c.writeFn
	}
	return writeSecretClipboard
}

func (c *secretClipboardController) clearer() func([16]byte, string) (bool, bool) {
	if c.clearFn != nil {
		return c.clearFn
	}
	return clearClipboardIfOwned
}

func (c *secretClipboardController) SetGeneration(gen uint64) {
	c.mu.Lock()
	c.generation = gen
	c.mu.Unlock()
}

// Copy writes text and atomically arms the auto-clear timer under the same lock
// so consecutive copies always keep the latest token and countdown.
func (c *secretClipboardController) Copy(gen uint64, text string, clearAfter time.Duration) (token [16]byte, stale bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.generation {
		return [16]byte{}, true, nil
	}
	tok, err := c.writer()(text)
	if err != nil {
		return [16]byte{}, false, err
	}
	c.activeToken = tok
	c.activeSeq++
	seq := c.activeSeq
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if clearAfter > 0 {
		c.armTimerLocked(gen, tok, seq, clearAfter)
	}
	return tok, false, nil
}

func (c *secretClipboardController) armTimerLocked(gen uint64, tok [16]byte, seq uint64, delay time.Duration) {
	c.timer = time.AfterFunc(delay, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.generation != gen || c.activeSeq != seq || c.activeToken != tok {
			return
		}
		_, busy := c.clearer()(tok, "")
		if busy {
			c.armTimerLocked(gen, tok, seq, time.Second)
			return
		}
		c.activeToken = [16]byte{}
		c.timer = nil
	})
}

// RevokeSession immediately advances generation (blocking any late Copy from
// writing to the OS clipboard) and attempts a non-blocking/brief clear without
// delaying session lock. If the clipboard is busy, it returns pendingTokenHex
// (non-secret 32-char hex) so a replacement GUI process can continue retrying.
func (c *secretClipboardController) RevokeSession(nextGen uint64) (cleared, busy bool, pendingTokenHex string) {
	c.mu.Lock()
	c.generation = nextGen
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	tok := c.activeToken
	if tok == ([16]byte{}) {
		c.mu.Unlock()
		return false, false, ""
	}
	clearFn := c.clearer()
	for attempt := 0; attempt < 3; attempt++ {
		cleared, busy = clearFn(tok, "")
		if !busy {
			c.activeToken = [16]byte{}
			c.mu.Unlock()
			return cleared, false, ""
		}
		c.mu.Unlock()
		time.Sleep(25 * time.Millisecond)
		c.mu.Lock()
		if c.activeToken != tok {
			c.mu.Unlock()
			return false, false, ""
		}
	}
	pendingHex := hex.EncodeToString(tok[:])
	c.mu.Unlock()
	return false, true, pendingHex
}

// ResumePendingClear is called by the newly spawned locked GUI process to finish
// clearing an owned clipboard token handed off when the old GUI exited during
// clipboard contention. Calls onDone(cleared) when finished or timed out.
func (c *secretClipboardController) ResumePendingClear(tokenHex string, onDone func(cleared bool)) {
	raw, err := hex.DecodeString(tokenHex)
	if err != nil || len(raw) != 16 {
		return
	}
	var tok [16]byte
	copy(tok[:], raw)
	c.mu.Lock()
	c.activeToken = tok
	clearFn := c.clearer()
	c.mu.Unlock()
	go func() {
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			c.mu.Lock()
			if c.activeToken != tok {
				c.mu.Unlock()
				return
			}
			cleared, busy := clearFn(tok, "")
			if !busy {
				c.activeToken = [16]byte{}
				c.mu.Unlock()
				if onDone != nil {
					onDone(cleared)
				}
				return
			}
			c.mu.Unlock()
			time.Sleep(250 * time.Millisecond)
		}
		if onDone != nil {
			onDone(false)
		}
	}()
}
