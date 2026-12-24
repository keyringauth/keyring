package keyring

import (
	"testing"
	"time"
)

func sweepingEvery(every time.Duration) Config {
	var cfg Config
	cfg.Sessions.SweepEvery = every

	return cfg
}

func TestTheSweepRunsEveryMinuteToEveryTwelveHours(t *testing.T) {
	t.Parallel()

	for every, want := range map[time.Duration]int64{
		0:                0,
		10 * time.Second: 1,
		5 * time.Minute:  5,
		2 * time.Hour:    120,
		24 * time.Hour:   720,
	} {
		if got := sweepMinutes(sweepingEvery(every)); got != want {
			t.Errorf("SweepEvery %s sweeps every %d minutes, want %d", every, got, want)
		}
	}
}

func TestASweepEveryThatCantWorkIsSaid(t *testing.T) {
	t.Parallel()

	for every, said := range map[time.Duration]bool{
		0:                false,
		5 * time.Minute:  false,
		12 * time.Hour:   false,
		13 * time.Hour:   true,
		12*time.Hour + 1: true,
		24 * time.Hour:   true,
		-1 * time.Second: false,
	} {
		if got := sweepProblem(sweepingEvery(every)) != ""; got != said {
			t.Errorf("SweepEvery %s has a problem: %t, want %t", every, got, said)
		}
	}
}

func TestTheScheduleAndItsLockAreThePHPPackages(t *testing.T) {
	t.Parallel()

	if got := sweepCron(5); got != "*/5 * * * *" {
		t.Errorf("every 5 minutes is %q", got)
	}
	if got := sweepCron(120); got != "0 */2 * * *" {
		t.Errorf("every 120 minutes is %q", got)
	}
	for minutes, want := range map[int64]time.Duration{1: 10 * time.Minute, 60: 120 * time.Minute, 720: 360 * time.Minute} {
		if got := sweepLockFor(minutes); got != want {
			t.Errorf("the lock for a sweep every %d minutes lasts %s, want %s", minutes, got, want)
		}
	}
}

func TestTheSweepLimitIsKeptWithinBounds(t *testing.T) {
	t.Parallel()

	cfg := Config{}
	for limit, want := range map[int]int{0: 1000, 50: 50, 1000: 1000, 50_000: 10_000} {
		cfg.Sessions.SweepLimit = limit
		if got := sweepLimitOf(cfg); got != want {
			t.Errorf("SweepLimit %d is %d, want %d", limit, got, want)
		}
	}
}

func TestAFailedAnnouncementWaitsLongerEachTimeUntilTheDayIsOut(t *testing.T) {
	t.Parallel()

	for attempts, want := range map[int64]int64{0: 300, 1: 300, 2: 600, 3: 1200, 9: 76_800, 10: 86_400, 255: 86_400} {
		if got := announceRetryAfter(attempts); got != want {
			t.Errorf("after %d tries the next waits %d seconds, want %d", attempts, got, want)
		}
	}
}

func TestATimeOfDayIsTwentyFourHourHoursAndMinutes(t *testing.T) {
	t.Parallel()

	for at, want := range map[string]bool{
		"03:00": true, "3:00": true, "23:59": true, "00:00": true,
		"24:00": false, "12:60": false, "3am": false, "03": false, "03:0": false, "": false, "+3:00": false, "03:+1": false,
		"-0:30": false, "-1:00": false, "03:-1": false, " 3:00": false, "3:00 ": false,
	} {
		if got := isTimeOfDay(at); got != want {
			t.Errorf("%q is a time of day: %t, want %t", at, got, want)
		}
	}
}
