package keyring_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/schema"

	keyring "keyringauth.com/go"
)

type noopResetter struct{}

func (noopResetter) Reset(context.Context, *user, map[string]any) error { return nil }

func seedOwnedData(t testing.TB, client *laraveltest.Client, id int64, email string, n int) {
	t.Helper()

	ctx := client.Context()
	row := fmt.Sprintf("%026d", n)
	now := date.Now(ctx).UTC().Truncate(time.Second)
	later := now.Add(24 * time.Hour)

	inserts := []struct {
		table  string
		values db.Values
	}{
		{"keyring_authenticators", db.Values{
			"id": row, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
			"factor": "totp", "name": "Phone", "created_at": now, "updated_at": now,
		}},
		{"keyring_devices", db.Values{
			"id": row, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
			"token_hash": row, "trusted_until": later, "created_at": now, "updated_at": now,
		}},
		{"keyring_pending_changes", db.Values{
			"id": row, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
			"attribute": "email", "value": "encrypted", "confirm_token": row, "revert_token": row,
			"expires_at": later, "created_at": now, "updated_at": now,
		}},
		{"keyring_failure_counts", db.Values{
			"id": row, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
			"factor": "password", "authenticator": "password", "failures": 2,
			"created_at": now, "updated_at": now,
		}},
		{"keyring_events", db.Values{
			"id": row, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
			"type": "signed_in", "ip": "203.0.113.7", "created_at": now,
		}},
		{"keyring_password_holds", db.Values{
			"id": row, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
			"created_at": now, "updated_at": now,
		}},
		{"keyring_sign_in_changes", db.Values{
			"id": row, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
			"changed_at": now, "created_at": now, "updated_at": now,
		}},
		{"password_reset_tokens", db.Values{
			"email": email, "token": "hashed", "created_at": now,
		}},
	}
	for _, ins := range inserts {
		if err := db.Table(ins.table).Insert(ctx, ins.values); err != nil {
			t.Fatalf("insert into %s: %v", ins.table, err)
		}
	}
	if _, err := db.Table("users").Where("id", "=", id).Update(ctx, db.Values{"remember_token": "the-old-token"}); err != nil {
		t.Fatal(err)
	}
}

func ownedCounts(t testing.TB, client *laraveltest.Client, id int64) [7]int {
	t.Helper()

	tables := []string{
		"keyring_authenticators",
		"keyring_devices",
		"keyring_pending_changes",
		"keyring_failure_counts",
		"keyring_events",
		"keyring_password_holds",
		"keyring_sign_in_changes",
	}
	var counts [7]int
	for i, table := range tables {
		n, err := db.Table(table).
			Where("authenticatable_type", "=", `App\Models\User`).
			Where("authenticatable_id", "=", id).
			Count(client.Context())
		if err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		counts[i] = n
	}

	return counts
}

func resetTokenCount(t testing.TB, client *laraveltest.Client, email string) int {
	t.Helper()

	n, err := db.Table("password_reset_tokens").Where("email", "=", email).Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return n
}

func userEndReasons(t testing.TB, client *laraveltest.Client, id int64) []string {
	t.Helper()

	var reasons []string
	uid := fmt.Sprintf("%d", id)
	for _, row := range sessionRows(t, client) {
		if row.UserID != uid {
			continue
		}
		if row.EndReason == nil {
			reasons = append(reasons, "")
		} else {
			reasons = append(reasons, *row.EndReason)
		}
	}
	slices.Sort(reasons)

	return reasons
}

func TestUserDeletedSignsOutAndCleansAllTables(t *testing.T) {
	parallel(t)

	var mu sync.Mutex
	var ended []keyring.RegisteredSessionEnded
	k := quick(func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
	}).ResetPasswordsWith(noopResetter{})
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.RegisteredSessionEnded) error {
			mu.Lock()
			ended = append(ended, e)
			mu.Unlock()

			return nil
		}))
	}))
	client.FreezeSecond()

	taylorID := createUser(t, client, "taylor@example.com")
	abigailID := createUser(t, client, "abigail@example.com")

	tb1 := browser(client, "Browser 1")
	tb2 := browser(client, "Browser 2")
	signIn(tb1, "taylor@example.com", password).AssertOK()
	signIn(tb2, "taylor@example.com", password).AssertOK()

	ab1 := browser(client, "Browser 3")
	signIn(ab1, "abigail@example.com", password).AssertOK()

	seedOwnedData(t, client, taylorID, "taylor@example.com", 1)
	seedOwnedData(t, client, abigailID, "abigail@example.com", 2)

	abigailBefore := ownedCounts(t, client, abigailID)
	taylor, _ := model.Find[user](client.Context(), taylorID)

	if err := k.UserDeleted(client.Context(), &taylor); err != nil {
		t.Fatal(err)
	}

	if got := userEndReasons(t, client, taylorID); !slices.Equal(got, []string{"account_deleted", "account_deleted"}) {
		t.Fatalf("expected both Taylor sessions ended as account_deleted, got %v", got)
	}
	if got := ownedCounts(t, client, taylorID); got != [7]int{} {
		t.Fatalf("expected all 7 owned tables empty for Taylor, got %v", got)
	}
	if got := resetTokenCount(t, client, "taylor@example.com"); got != 0 {
		t.Fatalf("expected Taylor's reset token deleted, got %d", got)
	}

	// Abigail's data is completely untouched.
	if got := userEndReasons(t, client, abigailID); !slices.Equal(got, []string{""}) {
		t.Fatalf("expected Abigail's session still open, got %v", got)
	}
	if got := ownedCounts(t, client, abigailID); got != abigailBefore {
		t.Fatalf("expected Abigail's owned rows untouched: want %v, got %v", abigailBefore, got)
	}
	if got := resetTokenCount(t, client, "abigail@example.com"); got != 1 {
		t.Fatalf("expected Abigail's reset token untouched, got %d", got)
	}

	// Taylor's browsers are signed out on next request, while Abigail's session stays active
	// (Abigail has a seeded password hold, so /user/sessions returns 403 change-password rather than 401 signed-out).
	if signedIn(t, tb1) || signedIn(t, tb2) {
		t.Fatal("expected Taylor's browsers to be signed out")
	}
	ab1.GetJSON("/user/sessions").AssertStatus(403)

	// Calling UserDeleted a second time is idempotent and announces nothing more.
	if err := k.UserDeleted(client.Context(), &taylor); err != nil {
		t.Fatalf("second UserDeleted failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ended) != 2 || ended[0].Reason != "account_deleted" || ended[1].Reason != "account_deleted" {
		t.Fatalf("expected exactly 2 RegisteredSessionEnded(account_deleted), got %+v", ended)
	}
}

func TestUserSoftDeletedSignsOutAndKeepsOwnedRows(t *testing.T) {
	parallel(t)

	var mu sync.Mutex
	var ended []keyring.RegisteredSessionEnded
	k := quick(func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
	}).ResetPasswordsWith(noopResetter{})
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.RegisteredSessionEnded) error {
			mu.Lock()
			ended = append(ended, e)
			mu.Unlock()

			return nil
		}))
	}))
	client.FreezeSecond()

	taylorID := createUser(t, client, "taylor@example.com")
	abigailID := createUser(t, client, "abigail@example.com")

	tb1 := browser(client, "Browser 1")
	signIn(tb1, "taylor@example.com", password).AssertOK()
	ab1 := browser(client, "Browser 2")
	signIn(ab1, "abigail@example.com", password).AssertOK()

	seedOwnedData(t, client, taylorID, "taylor@example.com", 1)
	seedOwnedData(t, client, abigailID, "abigail@example.com", 2)

	taylorBefore := ownedCounts(t, client, taylorID)
	taylor, _ := model.Find[user](client.Context(), taylorID)

	if err := k.UserSoftDeleted(client.Context(), &taylor); err != nil {
		t.Fatal(err)
	}

	if got := userEndReasons(t, client, taylorID); !slices.Equal(got, []string{"account_deleted"}) {
		t.Fatalf("expected Taylor session ended as account_deleted, got %v", got)
	}
	if rememberTokenOf(t, client, "taylor@example.com") == "the-old-token" {
		t.Fatal("expected Taylor's remember_token to be cycled")
	}
	if trusted, err := db.Table("keyring_devices").Where("authenticatable_id", "=", taylorID).WhereNotNull("trusted_until").Count(client.Context()); err != nil || trusted != 0 {
		t.Fatalf("expected Taylor's devices distrusted, got %d (err=%v)", trusted, err)
	}
	if cancelled, err := db.Table("keyring_pending_changes").Where("authenticatable_id", "=", taylorID).WhereNotNull("cancelled_at").Count(client.Context()); err != nil || cancelled != 1 {
		t.Fatalf("expected Taylor's pending change cancelled, got %d (err=%v)", cancelled, err)
	}
	if got := resetTokenCount(t, client, "taylor@example.com"); got != 0 {
		t.Fatalf("expected Taylor's reset link forgotten, got %d", got)
	}
	// Owned rows stay in case the user is restored.
	if got := ownedCounts(t, client, taylorID); got != taylorBefore {
		t.Fatalf("expected soft delete to keep owned rows: want %v, got %v", taylorBefore, got)
	}

	// Abigail untouched.
	if rememberTokenOf(t, client, "abigail@example.com") != "the-old-token" {
		t.Fatal("expected Abigail's remember_token untouched")
	}
	if got := resetTokenCount(t, client, "abigail@example.com"); got != 1 {
		t.Fatalf("expected Abigail's reset link untouched, got %d", got)
	}
	if signedIn(t, tb1) {
		t.Fatal("expected Taylor signed out")
	}
	ab1.GetJSON("/user/sessions").AssertStatus(403)

	// Idempotent second call.
	if err := k.UserSoftDeleted(client.Context(), &taylor); err != nil {
		t.Fatalf("second UserSoftDeleted failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ended) != 1 || ended[0].Reason != "account_deleted" {
		t.Fatalf("expected 1 RegisteredSessionEnded(account_deleted), got %+v", ended)
	}
}

func TestUserDeletedWithoutPasswordResetsLeavesResetTokens(t *testing.T) {
	parallel(t)

	k := quick() // Features.ResetPasswords is false by default.
	client := newApp(t, k)
	client.FreezeSecond()

	id := createUser(t, client, "taylor@example.com")
	seedOwnedData(t, client, id, "taylor@example.com", 1)
	taylor, _ := model.Find[user](client.Context(), id)

	if err := k.UserDeleted(client.Context(), &taylor); err != nil {
		t.Fatal(err)
	}
	if got := resetTokenCount(t, client, "taylor@example.com"); got != 1 {
		t.Fatalf("expected reset token untouched when ResetPasswords is off, got %d", got)
	}
	if got := ownedCounts(t, client, id); got != [7]int{} {
		t.Fatalf("expected all owned tables cleared, got %v", got)
	}
}

func TestModelDeleteTriggersCleanupAndRespectsRollback(t *testing.T) {
	parallel(t)

	var mu sync.Mutex
	var ended []keyring.RegisteredSessionEnded
	k := quick(func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
	}).ResetPasswordsWith(noopResetter{})
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.RegisteredSessionEnded) error {
			mu.Lock()
			ended = append(ended, e)
			mu.Unlock()

			return nil
		}))
	}))
	client.FreezeSecond()

	id := createUser(t, client, "taylor@example.com")
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.com", password).AssertOK()
	seedOwnedData(t, client, id, "taylor@example.com", 1)
	taylor, _ := model.Find[user](client.Context(), id)

	// A rolled-back transaction that calls model.Delete must NOT run cleanup or announce session end.
	rollbackErr := errors.New("abort transaction")
	err := db.Transaction(client.Context(), func(ctx context.Context) error {
		if err := model.Delete(ctx, &taylor); err != nil {
			return err
		}

		return rollbackErr
	})
	if !errors.Is(err, rollbackErr) {
		t.Fatalf("expected rollbackErr, got %v", err)
	}
	if got := userEndReasons(t, client, id); !slices.Equal(got, []string{""}) {
		t.Fatalf("expected session still open after rolled-back delete, got %v", got)
	}
	mu.Lock()
	if len(ended) != 0 {
		t.Fatalf("expected 0 announcements after rolled-back delete, got %d", len(ended))
	}
	mu.Unlock()

	// A real model.Delete automatically triggers UserDeleted.
	if err := model.Delete(client.Context(), &taylor); err != nil {
		t.Fatal(err)
	}
	if got := userEndReasons(t, client, id); !slices.Equal(got, []string{"account_deleted"}) {
		t.Fatalf("expected session ended as account_deleted after model.Delete, got %v", got)
	}
	if got := ownedCounts(t, client, id); got != [7]int{} {
		t.Fatalf("expected all owned tables cleared after model.Delete, got %v", got)
	}
	if got := resetTokenCount(t, client, "taylor@example.com"); got != 0 {
		t.Fatalf("expected reset token cleared after model.Delete, got %d", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ended) != 1 || ended[0].Reason != "account_deleted" {
		t.Fatalf("expected 1 RegisteredSessionEnded(account_deleted), got %+v", ended)
	}
}

func TestUserDeletedToleratesPartialFailure(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
	}).ResetPasswordsWith(noopResetter{})
	client := newApp(t, k)
	client.FreezeSecond()

	id := createUser(t, client, "taylor@example.com")
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.com", password).AssertOK()
	seedOwnedData(t, client, id, "taylor@example.com", 1)
	taylor, _ := model.Find[user](client.Context(), id)

	// Drop one table in the middle of the cleanup order to force a partial failure.
	if err := schema.Drop(client.Context(), "keyring_failure_counts"); err != nil {
		t.Fatal(err)
	}

	err := k.UserDeleted(client.Context(), &taylor)
	if err == nil {
		t.Fatal("expected UserDeleted to return an error when a table is missing")
	}

	// Despite the missing table, sessions were still revoked, reset tokens deleted,
	// and every remaining owned table (before AND after keyring_failure_counts) was cleared.
	if got := userEndReasons(t, client, id); !slices.Equal(got, []string{"account_deleted"}) {
		t.Fatalf("expected session still ended as account_deleted despite partial failure, got %v", got)
	}
	if got := resetTokenCount(t, client, "taylor@example.com"); got != 0 {
		t.Fatalf("expected reset token still deleted despite partial failure, got %d", got)
	}
	for _, table := range []string{
		"keyring_authenticators",
		"keyring_devices",
		"keyring_pending_changes",
		"keyring_events",
		"keyring_password_holds",
		"keyring_sign_in_changes",
	} {
		n, countErr := db.Table(table).Where("authenticatable_id", "=", id).Count(client.Context())
		if countErr != nil {
			t.Fatalf("count %s: %v", table, countErr)
		}
		if n != 0 {
			t.Fatalf("expected %s to be cleared despite failure on keyring_failure_counts, got %d rows", table, n)
		}
	}

	// Nil guards.
	if err := k.UserDeleted(client.Context(), nil); err == nil {
		t.Fatal("expected error for nil user in UserDeleted")
	}
	if err := k.UserSoftDeleted(client.Context(), nil); err == nil {
		t.Fatal("expected error for nil user in UserSoftDeleted")
	}
}
