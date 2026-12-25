package keyring

import (
	"context"
	"crypto/sha1"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/mail"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Email verification, as the PHP package's EmailVerificationController and
// VerificationLink, for a user type that verifies its address (see
// [Features.EmailVerification]).
//
// The emailed link is signed relative to the site, as the PHP package signs
// Laravel's VerifyEmail link, so one either side sends opens on the other.
// Opening it verifies nothing: whatever opens a link before the person does
// (a mail scanner, a browser loading it ahead) shouldn't be what verifies
// the address. Its page's button posts the link's expires and signature
// back in the body.
//
// Where registration hides who has an account, a new user can't sign in
// until their address is verified: a password that worked straight away
// would tell whoever just registered an address that it was free. The link
// alone verifies nothing either. Followed while signed out, it lets that
// one browser sign in to that one account, and signing in is what verifies
// the address, so it takes the mailbox and the password together.

// verifyingKey is where a followed link is kept in the session, as the PHP
// package's VerificationLink::KEY.
const verifyingKey = "keyring.verifying"

// followedLink is a verification link this browser followed signed out.
type followedLink struct {
	ID      string `json:"id"`
	Hash    string `json:"hash"`
	Expires int64  `json:"expires"`
}

// verificationHash is the {hash} of a verification link: the SHA-1 of the
// address, in hex, as Laravel's sha1($user->getEmailForVerification()).
func verificationHash(address string) string {
	sum := sha1.Sum([]byte(address))

	return hex.EncodeToString(sum[:])
}

// mustVerifyEmail reports whether the user type says whether an address is
// verified, as Laravel for Go's auth asks it: it's an auth.MustVerifyEmail.
func mustVerifyEmail[U any]() bool {
	return reflect.TypeFor[U]().Implements(reflect.TypeFor[auth.MustVerifyEmail]())
}

// keepsVerification reports whether the user type has a field Keyring
// marks an address verified in, as it saves a new address that has just
// confirmed or a first emailed sign-in: an EmailVerified bool, or an
// EmailVerifiedAt that's a *time.Time, a time.Time or a sql.NullTime.
func keepsVerification[U any]() bool {
	user := reflect.TypeFor[U]()
	if field, ok := user.FieldByName("EmailVerified"); ok && field.Type.Kind() == reflect.Bool {
		return true
	}
	field, ok := user.FieldByName("EmailVerifiedAt")
	if !ok {
		return false
	}
	switch field.Type {
	case reflect.TypeFor[*time.Time](), reflect.TypeFor[time.Time](), reflect.TypeFor[sql.NullTime]():
		return true
	}

	return false
}

// emailVerified reports whether the user verified their address: as the
// user type's HasVerifiedEmail says, as Laravel for Go's auth asks it, for
// an auth.MustVerifyEmail. A user type that isn't one, with email
// verification off, is read as before: an EmailVerified that's true, or an
// EmailVerifiedAt that holds a time.
func emailVerified[U any](user *U) bool {
	if verifiable, ok := any(*user).(auth.MustVerifyEmail); ok {
		return verifiable.HasVerifiedEmail()
	}

	v := reflect.ValueOf(user).Elem()
	if field := v.FieldByName("EmailVerified"); field.IsValid() && field.Kind() == reflect.Bool {
		return field.Bool()
	}

	switch at := v.FieldByName("EmailVerifiedAt").Interface().(type) {
	case *time.Time:
		return at != nil && !at.IsZero()
	case time.Time:
		return !at.IsZero()
	case sql.NullTime:
		return at.Valid
	}

	return false
}

// setEmailVerified marks the user value verified at at, for a provider
// that saved it without changing the value it was given.
func setEmailVerified[U any](user *U, at time.Time) {
	v := reflect.ValueOf(user).Elem()
	if field := v.FieldByName("EmailVerified"); field.IsValid() && field.Kind() == reflect.Bool {
		field.SetBool(true)

		return
	}

	field := v.FieldByName("EmailVerifiedAt")
	switch field.Interface().(type) {
	case *time.Time:
		field.Set(reflect.ValueOf(&at))
	case time.Time:
		field.Set(reflect.ValueOf(at))
	case sql.NullTime:
		field.Set(reflect.ValueOf(sql.NullTime{Time: at, Valid: true}))
	}
}

// addressVerified reports whether the user's address counts as proven: it's
// verified, or Keyring doesn't verify addresses (Features.EmailVerification
// off), as the PHP package asks a model that isn't MustVerifyEmail.
func (k *Keyring[U]) addressVerified(user *U) bool {
	return !k.config.Features.EmailVerification || emailVerified(user)
}

// AllowSignInWhen decides who may sign in at all, as the PHP package's
// allowSignInWhen(). Someone it turns away is answered as a wrong password
// is, by every way in: a password, a passkey alone, an answer at the
// challenge for a sign in that was waiting, and "remember me". A browser
// already signed in is signed out on its next request, and the first
// request it refuses ends every session the account has that hasn't
// expired, idled out or not, with their "remember me" cookies and trusted
// devices, so one that stayed away meanwhile doesn't work again the moment
// the account is let back.
//
// It's asked on every signed-in request, so answer from the user you're
// given rather than with a query.
func (k *Keyring[U]) AllowSignInWhen(allowed func(ctx context.Context, user *U) bool) *Keyring[U] {
	k.signInGate = allowed

	return k
}

// AllowsSignIn reports whether the user may be signed in, as the PHP
// package's Keyring::allowsSignIn(): the application lets them
// (AllowSignInWhen), and, where registration hides who has an account,
// their address is verified, or this browser followed their verification
// link. There, a password that worked straight away would tell whoever
// just registered an address that it was free. Outside a request, give a
// nil r: a link followed then counts for nothing, as it does for a request
// without a session.
func (k *Keyring[U]) AllowsSignIn(r *web.Request, user *U) bool {
	return k.allowsSignIn(r, user)
}

// allowsSignIn is AllowsSignIn. Without proving the address it asks
// nothing of the database, so it can't fail.
func (k *Keyring[U]) allowsSignIn(r *web.Request, user *U) bool {
	allowed, _ := k.allowsSignInBy(r, user, false)

	return allowed
}

// allowsSignInCtx reports whether user may sign in outside a request,
// passing ctx to AllowSignInWhen. Because there is no request or session,
// a followed verification link counts for nothing.
func (k *Keyring[U]) allowsSignInCtx(ctx context.Context, user *U) bool {
	if k.config.hidesRegisteredAddresses() && !k.addressVerified(user) {
		return false
	}
	if k.signInGate == nil {
		return true
	}

	return k.signInGate(ctx, user)
}

// allowsSignInBy is AllowsSignIn for a sign in that does or doesn't prove
// the address (provesAddress), as the PHP package's allowsSignIn($user,
// provesAddress:): where registration hides who has an account, an
// unverified account signs in from the browser that followed its link, or
// with an emailed code that signs in, which proves the address and
// verifies it. An unverified account with any way in stored, a password
// (one the application lets it have or not) or any confirmed authenticator
// (an identity provider linked, a passkey, an app, or the application's
// own), never signs in by email, whatever registration does: whoever
// registered the address set that way in, and the owner signing in by
// email would leave it working. The emailed code's own rows count for
// nothing, as they do while codes sign in.
func (k *Keyring[U]) allowsSignInBy(r *web.Request, user *U, provesAddress bool) (bool, error) {
	unverified := !k.addressVerified(user)
	if provesAddress && unverified {
		ctx := context.Background()
		if r != nil {
			ctx = r
		}
		if stored, err := k.storedSignInMethod(ctx, user); err != nil || stored {
			return false, err
		}
	}
	if k.config.hidesRegisteredAddresses() && unverified && !provesAddress && (r == nil || !r.HasSession() || !k.followedLinkFor(r, user)) {
		return false, nil
	}
	if k.signInGate == nil {
		return true, nil
	}
	if r == nil {
		return k.signInGate(context.Background(), user), nil
	}

	return k.signInGate(r, user), nil
}

// storedSignInMethod reports whether the user has a way in stored besides
// the emailed code, as the PHP package's hasSignInMethodStored(): a
// password, or any confirmed authenticator but an emailed code's own.
func (k *Keyring[U]) storedSignInMethod(ctx context.Context, user *U) (bool, error) {
	if passwordOf(user) != "" {
		return true, nil
	}
	owner := accountOf(k.config, user)

	return db.Table("keyring_authenticators").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereNotNull("confirmed_at").
		Where("factor", "!=", "email-code").
		Exists(ctx)
}

// followedLinkFor reports whether this browser followed the link sent to
// the user's address, while it's good.
func (k *Keyring[U]) followedLinkFor(r *web.Request, user *U) bool {
	link, ok := r.Session().Value[followedLink](verifyingKey)
	if !ok {
		return false
	}

	id := subtle.ConstantTimeCompare([]byte(strconv.FormatInt(idOf(user), 10)), []byte(link.ID))
	hash := subtle.ConstantTimeCompare([]byte(verificationHash(emailOf(user))), []byte(link.Hash))

	return id&hash == 1 && link.Expires >= unixNow(r)
}

// verifyOnSignIn verifies the address of a user who signed in from the
// browser that followed their link, as the PHP package's
// VerificationLink::signedIn(), and forgets the link once it has: a
// failure leaves the link to try again with.
func (k *Keyring[U]) verifyOnSignIn(r *web.Request, user *U) error {
	if !k.config.hidesRegisteredAddresses() || !k.followedLinkFor(r, user) {
		return nil
	}

	if !emailVerified(user) {
		if err := k.markVerified(r, user); err != nil {
			return err
		}
	}
	r.Session().Forget(verifyingKey)

	return nil
}

// verifiedByReset verifies the address of a user who finished a password
// reset, where registration hides who has an account, as the PHP
// package's VerificationLink::passwordReset(): the link went to the
// address too, so finishing one proves it as the verification link does.
// Without it, the owner of an address someone else registered could reset
// its password and still not sign in.
//
// Only the address the link went to is verified, and only while the
// account still has it: the user is read again under the lock on their
// sessions and row (holdingUserRow), so an address the reset's action, a
// listener ahead of this one, or an email change that locks the row
// changed in the meantime stays as it is. A change that doesn't lock the
// row could still land between the read and the verification.
func (k *Keyring[U]) verifiedByReset(ctx context.Context, e PasswordReset[U]) error {
	if !k.config.hidesRegisteredAddresses() || e.User == nil {
		return nil
	}
	proven := e.proven
	if proven == "" {
		proven = emailOf(e.User)
	}

	owner := accountOf(k.config, e.User)
	var verified *U
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			stored, err := k.findUser(ctx, owner.id)
			if err != nil || stored == nil || emailOf(stored) != proven || emailVerified(stored) {
				return err
			}
			if err := k.recordVerified(ctx, stored); err != nil {
				return err
			}
			verified = stored

			return nil
		})
	})
	if err != nil || verified == nil {
		return err
	}
	if emailOf(e.User) == proven && !emailVerified(e.User) {
		setEmailVerified(e.User, date.Now(ctx).UTC().Truncate(time.Second))
	}

	return event.Dispatch(ctx, Verified[U]{User: verified})
}

// markVerified records that the user verified their address, through the
// application's auth.EmailVerifier (Register checks there is one), and says
// so with Verified, as Laravel's markEmailAsVerified() and its event.
func (k *Keyring[U]) markVerified(ctx context.Context, user *U) error {
	if err := k.recordVerified(ctx, user); err != nil {
		return err
	}

	return event.Dispatch(ctx, Verified[U]{User: user})
}

// recordVerified is markVerified without the event.
func (k *Keyring[U]) recordVerified(ctx context.Context, user *U) error {
	verifier, ok := k.users.(auth.EmailVerifier[U])
	if !ok {
		return fmt.Errorf("%w: %T has no MarkEmailAsVerified", errNoEmailVerifier, k.users)
	}
	if err := verifier.MarkEmailAsVerified(ctx, user); err != nil {
		return err
	}
	if !emailVerified(user) {
		setEmailVerified(user, date.Now(ctx).UTC().Truncate(time.Second))
	}

	return nil
}

// errNoEmailVerifier is returned when the users Keyring finds can't record
// a verified address.
var errNoEmailVerifier = errors.New("keyring: email verification is on, but the users Keyring finds can't record a verified address")

// verificationLink is the user's verification link, as the PHP package
// builds Laravel's VerifyEmail link: the page's path, by its route's name
// wherever the application placed Keyring's routes, signed relative to the
// site, good for VerificationLinkFor, after the link root.
func (k *Keyring[U]) verificationLink(ctx context.Context, user *U) (link string, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			link, err = "", fmt.Errorf("%w: the verification link: %v", errNoticePanicked, recovered)
		}
	}()

	id, hash := strconv.FormatInt(idOf(user), 10), verificationHash(emailOf(user))
	path := k.config.Prefix + "/email/verify/" + url.PathEscape(id) + "/" + hash
	if routed, err := urls.Route(ctx, "verification.verify", "id", id, "hash", hash); err == nil {
		if parsed, err := url.Parse(routed); err == nil {
			path = parsed.EscapedPath()
		}
	}

	signed, err := signLink(ctx, path, date.Now(ctx).Add(k.config.VerificationLinkFor))
	if err != nil {
		return "", err
	}

	return k.linkRoot(ctx) + signed, nil
}

// sendVerificationLink emails the user their verification link, unless
// their address is verified, as Laravel's
// sendEmailVerificationNotification().
func (k *Keyring[U]) sendVerificationLink(ctx context.Context, user *U) error {
	if emailVerified(user) {
		return nil
	}

	link, err := k.verificationLink(ctx, user)
	if err != nil {
		return err
	}

	return k.sendAccountMail(ctx, user, recipientOf(user), AccountEmail{
		Type:    "verify_email",
		URL:     link,
		Minutes: int(k.config.VerificationLinkFor / time.Minute),
	})
}

// sendVerificationLater sends the user their verification link from the
// request's background work, with a copy of the user the request goes on
// without.
func (k *Keyring[U]) sendVerificationLater(r *web.Request, user *U) {
	copied := *user
	r.Background(func(ctx context.Context) error { return k.sendVerificationLink(ctx, &copied) })
}

// notifying counts one email of kind to recipient, as the PHP package's
// Throttle::notifying(): Limits.Notices every Limits.NoticesPer at most,
// under its keyring-notice: key. It returns how many seconds are left when
// that's used up, and then counts nothing.
func (k *Keyring[U]) notifying(ctx context.Context, kind, recipient string) (*int64, error) {
	if k.config.Limits.Notices <= 0 {
		return nil, nil
	}

	sum := sha1.Sum([]byte(kind + "|" + recipient))
	key := "keyring-notice:" + hex.EncodeToString(sum[:])
	refused, err := tooManyAttempts(ctx, key, int64(k.config.Limits.Notices))
	if err != nil {
		return nil, err
	}
	if refused {
		wait, err := availableIn(ctx, key)

		return &wait, err
	}
	_, err = hit(ctx, key, k.config.Limits.NoticesPer)

	return nil, err
}

// showVerificationNotice answers GET /email/verify: the page that asks the
// user to verify their address, with a status flashed before as its
// message, or the verified answer for an address that is.
func (k *Keyring[U]) showVerificationNotice(r *web.Request) *web.Response {
	if user := auth.User[U](r); user == nil || k.addressVerified(user) {
		return k.verifiedAnswer(r, false)
	}

	return k.render(r, "verify-email", map[string]any{"status": statusMessageOf(r)})
}

// showVerificationPage answers GET /email/verify/{id}/{hash}, the page the
// emailed link opens, once its signature is checked. It verifies nothing:
// the page's button posts the link's signature.
//
// A browser that isn't signed in is sent to sign in and comes back, as the
// auth middleware would send it. Where registration hides who has an
// account, having followed the link is what lets an unverified user sign
// in at all: the link is kept in the session under a new ID, and the
// sign-in-to-verify answer tells them to sign in.
func (k *Keyring[U]) showVerificationPage(r *web.Request) *web.Response {
	id, hash := r.PathValue("id"), r.PathValue("hash")
	user := auth.User[U](r)
	if user == nil {
		if !k.config.hidesRegisteredAddresses() {
			return web.Fail(auth.ErrUnauthenticated)
		}

		expires, _ := strconv.ParseInt(r.URL.Query().Get("expires"), 10, 64)
		regenerateSession(r)
		r.Session().Put(verifyingKey, followedLink{ID: id, Hash: hash, Expires: expires})

		return k.signInToVerify(r)
	}

	if refused := k.authorizeLink(r, user, id, hash); refused != nil {
		return refused
	}
	if k.addressVerified(user) {
		return k.verifiedAnswer(r, false)
	}

	query := r.URL.Query()

	return k.render(r, "email-verification", map[string]any{
		"email":     emailOf(user),
		"url":       r.URL.EscapedPath(),
		"expires":   query.Get("expires"),
		"signature": query.Get("signature"),
	})
}

// verifyEmail answers POST /email/verify/{id}/{hash}, the page's button,
// with the link's expires and signature in the body, which
// validPostedSignature has checked: the address is verified, if it wasn't,
// and the answer says it was just now.
func (k *Keyring[U]) verifyEmail(r *web.Request) *web.Response {
	user := auth.User[U](r)
	if refused := k.authorizeLink(r, user, r.PathValue("id"), r.PathValue("hash")); refused != nil {
		return refused
	}
	if !k.addressVerified(user) {
		if err := k.markVerified(r, user); err != nil {
			return web.Fail(err)
		}
	}

	return k.verifiedAnswer(r, true)
}

// sendVerification answers POST /email/verification-notification: another
// link, for an address that isn't verified. The address is whatever was
// typed at registration, and nobody has shown it's theirs, so it's mailed
// no more often from here than from the registration form, and out of the
// same count. The account is its own, so it's told when that's used up,
// with a 429 on Config.Email.
func (k *Keyring[U]) sendVerification(r *web.Request) *web.Response {
	user := auth.User[U](r)
	if k.addressVerified(user) {
		return k.verifiedAnswer(r, false)
	}

	wait, err := k.notifying(r, "registration", "mail:"+normalizeUsername(emailOf(user)))
	if err != nil {
		return web.Fail(err)
	}
	if wait != nil {
		// Throttle::exception()'s countdown, however long is left: there's
		// no lock here for anything else to end.
		return web.Fail(throttledOn(r, k.config.Email, ReasonThrottled, countdownMessage(*wait)))
	}

	// Sent off the request's goroutine, never waited on for the answer, as
	// the other account emails are.
	k.sendVerificationLater(r, user)

	return statusAnswer(r, "verification-link-sent")
}

// authorizeLink is Laravel's EmailVerificationRequest::authorize(): the
// link's {id} is the user's, and its {hash} is their address's, compared
// in constant time. A link that's someone else's, or for an address the
// account no longer has, goes on record (AccessRefused) and is Laravel's
// 403. It's nil for the user's own.
func (k *Keyring[U]) authorizeLink(r *web.Request, user *U, id, hash string) *web.Response {
	own := subtle.ConstantTimeCompare([]byte(strconv.FormatInt(idOf(user), 10)), []byte(id)) &
		subtle.ConstantTimeCompare([]byte(verificationHash(emailOf(user))), []byte(hash))
	if own == 1 {
		return nil
	}

	if err := event.Dispatch(r, AccessRefused[U]{User: user, Resource: "email_verification", ID: id}); err != nil {
		return web.Fail(err)
	}

	return web.Fail(&web.Error{Status: http.StatusForbidden, Message: "This action is unauthorized."})
}

// signInToVerify is the PHP package's SignInToVerifyResponse: a JSON
// request is told in a 401 naming the login page, and a page visit is sent
// there with the sign-in-to-verify status, the link kept as where to come
// back to.
func (k *Keyring[U]) signInToVerify(r *web.Request) *web.Response {
	login := k.loginURL(r)
	if wantsJSON(r) {
		return web.JSON(struct {
			Status   string `json:"status"`
			Message  string `json:"message"`
			Page     string `json:"page"`
			Redirect string `json:"redirect"`
		}{"sign-in-to-verify", statusMessages["sign-in-to-verify"], "login", login}).WithStatus(http.StatusUnauthorized)
	}

	r.Session().Put("url.intended", k.intendedURL(r))

	return web.Redirect(login).With("status", "sign-in-to-verify")
}

// verifiedAnswer is the PHP package's VerifiedResponse: on to where the
// browser was going, or Home, with ?verified=1 when the link it followed is
// what verified the address. JSON gets the same place, and whether it was
// just now.
func (k *Keyring[U]) verifiedAnswer(r *web.Request, justNow bool) *web.Response {
	home := k.config.Home
	if justNow {
		separator := "?"
		if strings.Contains(home, "?") {
			separator = "&"
		}
		home += separator + "verified=1"
	}
	redirect := k.intendedOr(r, home)

	if wantsJSON(r) {
		return web.JSON(struct {
			Status   string `json:"status"`
			Message  string `json:"message"`
			JustNow  bool   `json:"justNow"`
			Redirect string `json:"redirect"`
		}{"email-verified", statusMessages["email-verified"], justNow, redirect})
	}

	return web.Redirect(redirect)
}

// AccountEmail is an email registering, verifying an address or resetting
// a password sends, which isn't a security notice: its Type, verify_email
// (Laravel's VerifyEmail, the link to verify the address),
// already_registered (the PHP package's AlreadyRegistered, to an address
// someone tried to register with that has an account) or reset_password
// (Laravel's ResetPassword, the reset link), and whichever of the rest it
// has. It's a mail.Mailable, Keyring's own email; give
// [Notifications.AccountMail] a function to send the application's own.
type AccountEmail struct {
	Type string
	// URL is where the email's button goes: the signed verification link,
	// the login page, or the reset page's link with its token.
	URL string
	// Token is the reset link's token, for reset_password, for an
	// application that links to a page of its own with it, as Laravel's
	// ResetPassword::createUrlUsing() does: the page posts it back to POST
	// /reset-password with the address.
	Token string
	// ResetURL is where to reset a forgotten password, for
	// already_registered, or "" when the application has no password
	// resets.
	ResetURL string
	// Minutes is how long the verification or reset link works.
	Minutes int
	// Email is the new address, most of its name hidden (t•••@example.com),
	// for email_change_notice.
	Email string
	// RevertURL is the link that undoes an email change, for
	// email_change_notice, whose URL is the link to confirm the change
	// from the current address too, or "" when it needn't.
	RevertURL string
	// ExpiresAt is when the link to confirm an email change runs out, for
	// confirm_email_change, and ExpiresIn how long that is from when it
	// was sent, as Carbon's diffForHumans() says it ("23 hours from now").
	ExpiresAt time.Time
	ExpiresIn string
	// Contact is [Config.SupportContact], for email_change_notice.
	Contact string
	// Greeting is the greeting for who it's to, such as "Hello Taylor,",
	// from [Keyring.GreetUsing], or "" for none: given the user for
	// verify_email and reset_password, and the bare address for the rest.
	// Keyring's own verify_email and reset_password leave it out, keeping
	// Laravel's wording, so for those it's for an email of the
	// application's own. It's plain text, so escape it in HTML.
	Greeting string
}

// Build returns Keyring's own email, with the lines of the PHP package's
// (Laravel's VerifyEmail and ResetPassword, and Keyring's
// AlreadyRegistered): a plain-text
// body, its lines a blank line apart, and an HTML one with everything
// escaped, without Laravel's notification layout, as the security notices
// have it. Keyring's own open with the Greeting when there's one, as in
// the PHP package; Laravel's two keep their wording without it.
func (e AccountEmail) Build(context.Context) mail.Message {
	switch e.Type {
	case "reset_password":
		return accountMessage("", "Reset your password",
			[]string{"You are receiving this email because we received a password reset request for your account."},
			"Reset Password", e.URL,
			[]string{
				"This password reset link will expire in " + strconv.Itoa(e.Minutes) + " minutes.",
				"If you did not request a password reset, no further action is required.",
			})
	case "already_registered":
		after := []string{}
		if e.ResetURL != "" {
			after = append(after, "Forgotten your password? Reset it here: "+e.ResetURL)
		}
		after = append(after, "If this wasn't you, you can ignore this email.")

		return accountMessage(e.Greeting, "You already have an account",
			[]string{"Someone tried to create an account with this email address. It already has one, so nothing was created or changed."},
			"Sign in", e.URL, after)
	case "confirm_email_change":
		return accountMessage(e.Greeting, "Confirm your new email address",
			[]string{"Please confirm this is the new email address for your account."},
			"Confirm email address", e.URL,
			[]string{"This link expires " + e.ExpiresIn + ".", "If you didn't ask for this, you can ignore this email."})
	case "email_address_in_use":
		return accountMessage(e.Greeting, "Someone tried to use your email address",
			[]string{
				"Someone tried to change another account's email address to this one. This address already has an account, so nothing was changed.",
				"If this was you, sign in to your existing account instead. Otherwise, you can ignore this email.",
			}, "", "", nil)
	case "email_change_notice":
		before := []string{"Someone asked to change the email address on your account to " + e.Email + "."}
		action := ""
		if e.URL != "" {
			before = append(before, "To finish the change, confirm it from this address too.")
			action = "Confirm the change"
		}
		message := accountMessage(e.Greeting, "Your email address is being changed", before, action, e.URL,
			[]string{"Wasn't you? This link cancels the change and signs you out everywhere:", e.RevertURL})
		if e.Contact != "" {
			const line = "If this wasn't you and you need help, contact us:"
			message.Text += "\n\n" + line + " " + e.Contact
			if href := contactHref(e.Contact); href != "" {
				message.HTML += "\n<p>" + html.EscapeString(line) + ` <a href="` + html.EscapeString(href) + `">` + html.EscapeString(e.Contact) + "</a></p>"
			} else {
				message.HTML += "\n" + paragraph(line+" "+e.Contact)
			}
		}

		return message
	default:
		return accountMessage("", "Verify your email address",
			[]string{"Please click the button below to verify your email address."},
			"Verify Email Address", e.URL,
			[]string{"If you did not create an account, no further action is required."})
	}
}

// accountMessage is an email of the greeting (none for an empty one),
// lines before a button, the button (none for an empty action), and lines
// after.
func accountMessage(greeting, subject string, before []string, action, link string, after []string) mail.Message {
	text, htmlLines := opening(greeting)
	text = append(text, before...)
	for _, line := range before {
		htmlLines = append(htmlLines, paragraph(line))
	}

	if action != "" {
		text = append(text, action+": "+link)
		htmlLines = append(htmlLines, `<p><a href="`+html.EscapeString(link)+`">`+html.EscapeString(action)+`</a></p>`)
	}

	for _, line := range after {
		text = append(text, line)
		htmlLines = append(htmlLines, paragraph(line))
	}

	return mail.Message{Subject: subject, Text: strings.Join(text, "\n\n"), HTML: strings.Join(htmlLines, "\n")}
}

// sendAccountMail sends the email to an address with the mailer, not
// through the queue: the application's own from Notifications.AccountMail,
// or Keyring's, with the greeting for the user, or for the bare address
// when user is nil. As the PHP package's Laravel sends VerifyEmail,
// ResetPassword and AlreadyRegistered, none of them ShouldQueue: a queued
// one would keep its link (a reset link's token) in the jobs table, and in
// failed_jobs when sending fails. Every caller sends from r.Background, as
// PHP's defer(), so the mailer is never waited on for the answer and a
// failure is reported, not answered.
func (k *Keyring[U]) sendAccountMail(ctx context.Context, user *U, to mail.Address, email AccountEmail) (err error) {
	email.Greeting = k.Greeting(ctx, user, to.Email)
	var mailable mail.Mailable = email
	if k.config.Notifications.AccountMail != nil {
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					err = fmt.Errorf("%w: it panicked: %v", errAccountMail, recovered)
				}
			}()
			mailable = k.config.Notifications.AccountMail(ctx, email)
		}()
		if err != nil {
			return err
		}
		if mailable == nil {
			return fmt.Errorf("%w: it gave no email for %s", errAccountMail, email.Type)
		}
	}

	return mail.To(to).Send(ctx, mailable)
}

// errAccountMail is returned when Notifications.AccountMail gives no email.
var errAccountMail = errors.New("keyring: Notifications.AccountMail gave no email")
