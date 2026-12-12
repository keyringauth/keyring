package keyring

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/schedule"
)

// Keyring's console commands, the PHP package's Keyring\Console, which
// Register adds to the application:
//
//   - keyring:prune deletes what's past its time.
//   - keyring:sweep ends sessions that timed out with no request to end
//     them, and announces again those whose announcement was lost.
//   - keyring:sign-out signs one user out everywhere, or everyone with
//     --all.
//   - keyring:import copies Fortify's two-factor columns and
//     laravel/passkeys' passkeys into Keyring's authenticators.
//   - keyring:install checks the sign-in methods and features asked for,
//     and prints the settings that turn them on, with what's left to do.
//
// Register schedules keyring:prune every day at Config.PruneAt, and
// keyring:sweep every Sessions.SweepEvery once that's set, so they run
// wherever schedule:run does. Each exits with the PHP command's codes: 0
// when it worked, 1 when it didn't, and 2 for arguments that don't go
// together.

// commands are Keyring's console commands, for Register.
func (k *Keyring[U]) commands() []laravel.Command {
	return []laravel.Command{
		&pruneCommand[U]{k: k},
		&sweepCommand[U]{k: k},
		&signOutCommand[U]{k: k},
		&importCommand[U]{k: k},
		&installCommand[U]{k: k},
	}
}

// schedule runs keyring:sweep every Sessions.SweepEvery, before the prune,
// which leaves what the sweep has still to do: on one runner at a time,
// as two would wait for each other's rows and the second find nothing
// left, with an "already running" lock that lasts a few runs rather than
// Laravel's day, so a server that dies mid-sweep doesn't stop the sweep for
// longer than it keeps trying for (sweepLockFor). Then keyring:prune every
// day at Config.PruneAt, as the PHP package's schedulePruning(). A
// Sessions.SweepEvery it can't use as it is is warned of by the sweep
// (sweepCommand.Run): the schedule is built as the application starts,
// before App.Run gives slog the application's logger.
func (k *Keyring[U]) schedule(_ context.Context, s *schedule.Schedule) {
	if minutes := sweepMinutes(k.config); minutes > 0 {
		s.Command("keyring:sweep").Cron(sweepCron(minutes)).WithoutOverlappingFor(sweepLockFor(minutes)).OnOneRunner()
	}

	if k.config.PruneAt != "" {
		s.Command("keyring:prune").DailyAt(k.config.PruneAt)
	}
}

// isTimeOfDay reports whether at is a 24-hour time, such as "03:00", as
// the scheduler's DailyAt takes one: one or two digits of hours, and two of
// minutes, with no sign.
func isTimeOfDay(at string) bool {
	hours, minutes, found := strings.Cut(at, ":")
	if !found || len(minutes) != 2 || len(hours) < 1 || len(hours) > 2 || !allDigits(hours) || !allDigits(minutes) {
		return false
	}
	h, errH := strconv.Atoi(hours)
	m, errM := strconv.Atoi(minutes)

	return errH == nil && errM == nil && h < 24 && m < 60
}

// allDigits reports whether text is made of ASCII digits alone.
func allDigits(text string) bool {
	return !strings.ContainsFunc(text, func(r rune) bool { return r < '0' || r > '9' })
}

// warnOfSweepProblem logs what's wrong with Sessions.SweepEvery, if
// anything, once a day across the application's processes, as the PHP
// package's schedule warns of it, behind the same cache key. It's logged
// from the sweep, which App.Run has given slog the application's logger
// by then.
func warnOfSweepProblem(ctx context.Context, problem string) {
	sum := sha1.Sum([]byte(problem))
	if first, err := cache.Add(ctx, "keyring:sweep:problem:"+hex.EncodeToString(sum[:]), true, time.Duration(sweepGiveUpAfter)*time.Second); err != nil || first {
		slog.Default().WarnContext(ctx, problem)
	}
}

// invalid is the exit of a command given arguments that don't go
// together, as the PHP command's INVALID.
var invalid = console.Exit(2)

// failure is the exit of a command that didn't work, having said why, as
// the PHP command's FAILURE.
var failure = console.Exit(1)

// pruneCommand is keyring:prune, the PHP package's PruneCommand.
type pruneCommand[U auth.Authenticatable] struct {
	k *Keyring[U]
}

func (*pruneCommand[U]) Name() string { return "keyring:prune" }

func (*pruneCommand[U]) Description() string {
	return "Forget old devices, email changes, security events, sign-in changes, lifted password holds and ended sessions"
}

// Run deletes what Keyring keeps once its time is up, a table at a time,
// saying how many rows went from each as model:prune says it of a model,
// and stops at the first that fails.
func (p *pruneCommand[U]) Run(ctx context.Context, c *console.Console) error {
	ctx = db.ReadFromWriter(ctx)
	for _, pruner := range tablePruners {
		if err := prunedFrom(ctx, c, pruner, p.k.config); err != nil {
			return err
		}
	}

	count, err := pruneSessions(ctx, unixNow(ctx))
	if err != nil {
		return err
	}
	c.Infof("Pruned %d ended sessions.", count)

	return prunedFrom(ctx, c, holdsPruner, p.k.config)
}

// prunedFrom prunes one table and says how many rows went.
func prunedFrom(ctx context.Context, c *console.Console, pruner tablePruner, cfg Config) error {
	count, err := pruner.prune(ctx, cfg)
	if err != nil {
		return err
	}
	if count == 0 {
		c.Infof("No prunable [%s] records found.", pruner.table)
	} else {
		c.Infof("Pruned %d [%s] records.", count, pruner.table)
	}

	return nil
}

// sweepCommand is keyring:sweep, the PHP package's SweepCommand: it ends
// the sessions that timed out with no request to end them, and announces
// again those whose announcement was lost, so every session that ends is
// announced at least once. Keyring for Go has the PHP package's database
// driver alone, so there's always something to sweep.
type sweepCommand[U auth.Authenticatable] struct {
	k *Keyring[U]
}

func (*sweepCommand[U]) Name() string { return "keyring:sweep" }

func (*sweepCommand[U]) Description() string {
	return "End timed-out sessions and announce any ended session that was never announced"
}

func (s *sweepCommand[U]) Run(ctx context.Context, c *console.Console) error {
	// The records are read where they're written, as the PHP package's
	// useWritePdo(): a replica a moment behind would miss a session that
	// ended, or end one that's in use.
	ctx = db.ReadFromWriter(ctx)

	cfg := s.k.config
	if problem := sweepProblem(cfg); problem != "" {
		c.Warn(problem)
		warnOfSweepProblem(ctx, problem)
	}

	limit := sweepLimitOf(cfg)
	done, err := sweep(ctx, limit, idleOf(cfg))
	if err != nil {
		return err
	}

	c.Infof("Ended %d timed-out sessions, and announced %d ended sessions again.", done.ended, done.announcedAgain)
	if done.more {
		c.Warnf("More are left than one run may take (%d of each). The next run carries on.", limit)
	}

	return nil
}

// signOutCommand is keyring:sign-out, the PHP package's SignOutCommand,
// for whoever runs the application: end one user's sessions, or
// everyone's, without waiting for them to time out. A stolen laptop, an
// account that was got into, a leaked APP_KEY.
type signOutCommand[U auth.Authenticatable] struct {
	k              *Keyring[U]
	id, all, force bool
}

func (*signOutCommand[U]) Name() string { return "keyring:sign-out" }

func (*signOutCommand[U]) Description() string {
	return "Sign one user out of every session, or every user with --all"
}

func (s *signOutCommand[U]) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&s.id, "id", false, "Read the user as an ID only, when it is also someone else's username")
	flags.BoolVar(&s.all, "all", false, "Sign every user out")
	flags.BoolVar(&s.force, "force", false, "Sign every user out without asking first")
}

func (*signOutCommand[U]) Arguments() []laravel.Argument {
	return []laravel.Argument{{Name: "user", Description: "The user's ID, or their username"}}
}

func (s *signOutCommand[U]) Run(ctx context.Context, c *console.Console) error {
	if s.all == (len(c.Args) > 0) {
		c.Error("Name one user to sign out, or pass --all to sign out everyone.")

		return invalid
	}

	// The sessions are read where they're written, as the PHP package's
	// useWritePdo(): a replica a moment behind would miss one.
	ctx = db.ReadFromWriter(ctx)

	// Rust's audit: a lock only this process sees doesn't keep the web
	// server's requests out while this runs.
	if cacheIsProcessLocal(ctx) {
		c.Warn("The default cache store is this process's alone, so its locks don't keep the web server's requests out while this runs. Keyring looks for the user's sessions again until none are left open, but use a store every process shares, such as database or redis, wherever the app runs.")
	}

	if s.all {
		return s.everyone(ctx, c)
	}

	return s.one(ctx, c, c.Args[0])
}

// everyone ends every session, and with it what "remember me" could bring
// back. Trusted devices, pending email changes and passwords are left as
// they are: this signs people out, it doesn't say their accounts were
// taken.
func (s *signOutCommand[U]) everyone(ctx context.Context, c *console.Console) error {
	if !s.force {
		sure, err := c.Confirm(ctx, "Sign every user out of every session?", false)
		if err != nil {
			return err
		}
		if !sure {
			c.Warn("Nobody was signed out.")

			return failure
		}
	}

	if err := signOutEveryone(ctx); err != nil {
		return err
	}
	c.Info("Signed everyone out. Each browser finds out on its next request.")

	return nil
}

func (s *signOutCommand[U]) one(ctx context.Context, c *console.Console, name string) error {
	found, err := s.find(ctx, name)
	if err != nil {
		return err
	}
	if len(found) != 1 {
		if len(found) == 0 {
			c.Errorf("No user has the ID or username [%s].", name)
		} else {
			described := make([]string, len(found))
			for i, user := range found {
				described[i] = s.describe(user)
			}
			c.Errorf("[%s] could be %s. Pass --id with the ID of the one you mean.", name, strings.Join(described, " or "))
		}

		return failure
	}

	user := found[0]
	count, err := s.k.signOutEverywhere(ctx, user, "", reasonSignedOutEverywhere)
	if err != nil {
		return err
	}
	if err := event.Dispatch(ctx, SessionsRevoked[U]{User: user, Count: count}); err != nil {
		return err
	}

	noun := "sessions"
	if count == 1 {
		noun = "session"
	}
	c.Infof("Signed out %s: %d %s ended.", s.describe(user), count, noun)

	return nil
}

// find is whoever goes by the name: the user with that ID and the user
// with that username, who are usually the same person or only one of
// them. Both are looked for, so a name that could mean two people signs
// out neither. Only a name shaped like an ID, digits that fit, is looked
// for as one: Keyring keeps users by integer IDs, and some databases
// refuse to compare an address with a number.
func (s *signOutCommand[U]) find(ctx context.Context, name string) ([]*U, error) {
	var found []*U
	if couldBeID(name) {
		user, err := s.k.users.Find(ctx, name)
		if err != nil {
			return nil, err
		}
		if user != nil {
			found = append(found, user)
		}
	}

	if !s.id {
		user, err := s.k.users.FindForLogin(ctx, normalizeUsername(name))
		if err != nil {
			return nil, err
		}
		if user != nil && (len(found) == 0 || idOf(found[0]) != idOf(user)) {
			found = append(found, user)
		}
	}

	return found, nil
}

// couldBeID reports whether name is shaped like a user's ID: digits, and
// few enough of them to fit, as the PHP package's couldBeKey() has it for
// an integer key.
func couldBeID(name string) bool {
	if name == "" || len(name) > 18 {
		return false
	}
	for _, r := range name {
		if r < '0' || r > '9' {
			return false
		}
	}

	return true
}

// describe is a user as the command names them: their username, and their
// ID.
func (s *signOutCommand[U]) describe(user *U) string {
	name, _ := columnText(user, s.k.config.Username)

	return fmt.Sprintf("%s (ID %d)", name, idOf(user))
}
