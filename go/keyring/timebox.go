package keyring

import "time"

// timebox is started when a request begins to check a sign in. A refusal
// waits out the rest of the box before it answers, so how long it took says
// nothing about whether the account exists or which check refused it. A
// success answers at once, as the PHP package's does: whoever signed in
// knows the account exists anyway.
type timebox struct {
	started time.Time
	length  time.Duration
}

func startTimebox(length time.Duration) timebox {
	return timebox{started: time.Now(), length: length}
}

// remainingAt is what's left of the box at now. Nothing is left once it has
// passed: a check that took longer than the box isn't hidden, so keep the
// box longer than one password hash takes.
func (t timebox) remainingAt(now time.Time) time.Duration {
	return max(t.length-now.Sub(t.started), 0)
}

// wait waits out the rest of the box. It doesn't stop when the request is
// cancelled: a client that half-closes its connection would otherwise get
// its refusal early, and the timing would tell again. It times on the real
// clock, not the application's, which a test may have moved.
func (t timebox) wait() {
	if remaining := t.remainingAt(time.Now()); remaining > 0 {
		time.Sleep(remaining)
	}
}
