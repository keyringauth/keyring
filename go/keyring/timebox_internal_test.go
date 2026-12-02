package keyring

import (
	"context"
	"testing"
	"time"
)

func TestWhatsLeftOfTheTimeboxCountsDownFromTheStart(t *testing.T) {
	box := startTimebox(500 * time.Millisecond)

	if got := box.remainingAt(box.started); got != 500*time.Millisecond {
		t.Errorf("at the start %s is left, want 500ms", got)
	}
	if got := box.remainingAt(box.started.Add(200 * time.Millisecond)); got != 300*time.Millisecond {
		t.Errorf("200ms in %s is left, want 300ms", got)
	}
	if got := box.remainingAt(box.started.Add(2 * time.Second)); got != 0 {
		t.Errorf("once it has passed %s is left, want none", got)
	}
}

func TestWaitingTakesTheRestOfTheTimebox(t *testing.T) {
	box := startTimebox(50 * time.Millisecond)
	box.wait(context.Background())

	if took := time.Since(box.started); took < 50*time.Millisecond {
		t.Errorf("waiting took %s, less than the box", took)
	}
}
