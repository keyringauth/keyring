package keyring

import (
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/mail"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// The security emails: a notice to the user for each event worth telling
// them about, as the PHP package's SendSecurityNotifications sends them.
// That's a sign in from a new device, a new password (changed or reset), a
// password removed, a sign-in method added or removed, a second factor that
// failed after the first step passed, a recovery code used, new recovery
// codes, a sign in the risk signals stepped up and asked to tell the user
// about, a suspected cloned key (off until listed in Notifications.On), an
// account locked by failed attempts, an address changed (to the new address
// and the old one) and an address change undone (to the user, and to the
// address it was changed to). Registering, verifying an address, resetting
// a password and changing an address send emails of their own, which aren't
// notices (AccountEmail), and so do emailed codes.

// notificationTypes are every notification the PHP package sends, the
// security notices first, then the emails a flow needs, as its
// ManagesNotifications::NOTIFICATIONS lists them, and
// password_outcome_unknown, which only the ports send: the PHP package has
// no deadline to stop a password action at.
var notificationTypes = []string{
	"new_device", "password_changed", "password_removed", "password_outcome_unknown", "authenticator_added", "authenticator_removed",
	"second_factor_failed", "recovery_code_used", "recovery_codes_generated", "suspicious_activity",
	"clone_suspected", "account_locked", "email_changed", "email_change_reverted",
	"verification_code", "confirm_email_change", "email_change_notice", "email_address_in_use",
	"already_registered",
}

// notificationsOffByDefault are the notice types Keyring doesn't send
// unless the application lists them in [Notifications.On], as the PHP
// package's ManagesNotifications leaves clone_suspected out of
// DEFAULT_NOTIFICATIONS.
var notificationsOffByDefault = []string{"clone_suspected"}

// sends reports whether Keyring sends notices of kind: every type starts
// on except those in notificationsOffByDefault (clone_suspected), which
// need On, and Off turns any type off.
func (n Notifications) sends(kind string) bool {
	if slices.Contains(n.Off, kind) {
		return false
	}
	if slices.Contains(notificationsOffByDefault, kind) {
		return slices.Contains(n.On, kind)
	}

	return true
}

// SecurityNotice is a security email, as the PHP package's SecurityNotice
// holds it: its Type, such as new_device, and whichever of the rest it has
// to say. It's a mail.Mailable, Keyring's own email for the notice; give
// [Notifications.Mail] a function to send the application's own.
//
// Device holds what a browser sent, cut to one line of at most 500
// characters, so escape it wherever you show it.
type SecurityNotice struct {
	Type string
	// When is At as text, such as "Mon, Nov 30, 2026 3:04 PM", in UTC, as
	// the PHP package's toDayDateTimeString() writes it. WhenShown is the
	// time as the email shows it.
	When string
	At   time.Time
	// Timezone is the one the email shows At in: the user's, as
	// [Keyring.TimezoneUsing] gives it, or nil for UTC.
	Timezone *time.Location
	// Device is what the browser of the request it happened in is, such
	// as "Firefox on Windows", or "" for one Keyring couldn't name.
	Device string
	// IP is the request's address as Keyring keeps it, or "".
	IP string
	// URL is where the email's button goes, for a notice that has one: the
	// signed "this wasn't me" link of a new device, the application's
	// page for sign-in methods (Config.AuthenticatorsURL) when one was
	// added or new recovery codes made, or the reset password page when an
	// account is locked.
	URL string
	// Contact is [Config.SupportContact]: a page's URL or an address.
	Contact string
	// Name is the name of the sign-in method it's about, for
	// authenticator_added, authenticator_removed and clone_suspected, or
	// the first step's method for second_factor_failed when it wasn't the
	// password, or "".
	Name string
	// Remaining is how many recovery codes the set has left, for
	// recovery_code_used.
	Remaining int
	// Reasons are what the risk signals found, each finding's reason one
	// after another, for suspicious_activity, or "".
	Reasons string
	// Location is where Devices.Locator placed the request it happened in:
	// whichever of city, region and country it knew, in its order, each as
	// text cut to one line, and nothing else, so coordinates stay off the
	// queue. Nil when it placed it nowhere. [SecurityNotice.Place] says it
	// in words.
	Location Location
	// Greeting is the greeting for who it's to, such as "Hello Taylor,",
	// from [Keyring.GreetUsing], or "" for none. It's plain text, so escape
	// it in HTML.
	Greeting string
	// addressProven is whether what it's about proves the address is the
	// user's, so it goes to an address that isn't verified too: a password
	// changed from a reset link, say.
	addressProven bool
}

// noticeTexts are what each notice says, with the PHP package's wording.
var noticeTexts = map[string]struct{ subject, intro, action, ifNotYou string }{
	"new_device": {
		subject:  "New sign-in to your account",
		intro:    "Your account was just signed in to from a device we haven't seen before.",
		action:   "This wasn't me",
		ifNotYou: noticeIfNotYou,
	},
	"password_changed": {
		subject:  "Your password was changed",
		intro:    "The password for your account was just changed.",
		ifNotYou: noticeIfNotYou,
	},
	"password_removed": {
		subject:  "Your password was removed",
		intro:    "The password for your account was just removed. You now sign in another way, such as with a passkey.",
		ifNotYou: "If this wasn't you, someone else may be signed in to your account. Sign out of your account everywhere and remove any sign-in method you don't recognise straight away.",
	},
	"password_outcome_unknown": {
		subject:  "Your password may have been changed",
		intro:    "A change to the password for your account may have gone through, so your other sessions were signed out.",
		ifNotYou: "If this wasn't you, reset your password and check your sign-in methods straight away.",
	},
	"authenticator_removed": {
		subject:  "A sign-in method was removed",
		intro:    "\":name\" was removed from your account.",
		ifNotYou: noticeIfNotYou,
	},
	"authenticator_added": {
		subject:  "A sign-in method was added",
		intro:    "\":name\" was added as a way to sign in to your account.",
		action:   "Review your sign-in methods",
		ifNotYou: "If you didn't add it, someone else may be signed in to your account. Remove it, sign out of your account everywhere, and change your password straight away.",
	},
	"suspicious_activity": {
		subject:  "Unusual activity on your account",
		intro:    "We noticed something unusual and asked for extra verification: :reasons",
		ifNotYou: noticeIfNotYou,
	},
	"email_changed": {
		subject:  "Your email address was changed",
		intro:    "The email address on your account was just changed. You now sign in and recover your account with the new address. To undo it, use the link in the email we sent to the old address when the change was requested.",
		ifNotYou: noticeIfNotYou,
	},
	"email_change_reverted": {
		subject:  "Your email address change was undone",
		intro:    "A change to the email address on your account was just undone, and you were signed out everywhere.",
		ifNotYou: noticeIfNotYou,
	},
	"recovery_codes_generated": {
		subject:  "New recovery codes were made for your account",
		intro:    "A new set of recovery codes was made for your account. Any codes you saved before no longer work.",
		action:   "Review your sign-in methods",
		ifNotYou: "If you didn't make them, someone else may be signed in to your account. Sign out of your account everywhere, change your password, and remove any sign-in method you don't recognise straight away.",
	},
	"second_factor_failed": {
		subject:  "Someone entered your password",
		intro:    "Someone signed in with your password but couldn't complete the second step. If this wasn't you, your password is probably known to someone else.",
		ifNotYou: noticeIfNotYou,
	},
	"recovery_code_used": {
		subject:  "A recovery code was used",
		intro:    "A recovery code was used to sign in to your account. You have :remaining left.",
		ifNotYou: noticeIfNotYou,
	},
	"account_locked": {
		subject:  "Your account is locked",
		intro:    "Too many failed attempts to sign in have locked your account. Reset your password to unlock it.",
		action:   "Reset your password",
		ifNotYou: noticeIfNotYou,
	},
	"clone_suspected": {
		subject:  "A security key may have been copied",
		intro:    "\":name\" answered with an out-of-date counter, which can mean it was copied. We refused the sign-in.",
		ifNotYou: noticeIfNotYou,
	},
}

// noticeIfNotYou is what a notice says to do if it wasn't the user, unless
// its type says otherwise, as the PHP package's SecurityNotice::ifNotYou().
const noticeIfNotYou = "If this wasn't you, change your password and check your sign-in methods straight away."

// Subject is the email's subject.
func (n SecurityNotice) Subject() string {
	if n.Type == "second_factor_failed" && n.Name != "" {
		return "Someone started signing in to your account"
	}

	return noticeTexts[n.Type].subject
}

// Intro is what happened, the email's first line, with the sign-in
// method's Name, Reasons or Remaining in it for a notice about one.
func (n SecurityNotice) Intro() string {
	intro := noticeTexts[n.Type].intro
	if n.Type == "second_factor_failed" && n.Name != "" {
		intro = "Someone signed in with :name but couldn't complete the second step. If this wasn't you, someone else can probably sign in to that account."
	}

	return strings.NewReplacer(":name", n.Name, ":reasons", n.Reasons, ":remaining", strconv.Itoa(n.Remaining)).Replace(intro)
}

// Action is the label of the button to URL, for a notice that has one, or
// "".
func (n SecurityNotice) Action() string {
	return noticeTexts[n.Type].action
}

// IfNotYou is what to do if it wasn't the user, the email's last word
// before who to contact.
func (n SecurityNotice) IfNotYou() string {
	return noticeTexts[n.Type].ifNotYou
}

// Place is where the request came from, as the email says it: "near
// Leeds, United Kingdom", or "United Kingdom" when the country is all the
// locator knew, or "" for none. An IP address only places someone roughly,
// so a town is "near". A two-letter country code is named in English, from
// the table the PHP package and the Rust crate share.
func (n SecurityNotice) Place() string {
	text := func(field string) string {
		value, _ := n.Location.Get(field)
		text, _ := value.(string)

		return strings.TrimSpace(text)
	}
	town := text("city")
	if town == "" {
		town = text("region")
	}
	country := text("country")
	if country != "" {
		country = countryName(country)
	}

	switch {
	case town == "":
		return country
	case country == "":
		return "near " + town
	}

	return "near " + town + ", " + country
}

// countryName is a two-letter country code's English name ("GB" is
// "United Kingdom"), from the table bin/country-names writes from ICU. A
// code it doesn't know, and anything that isn't a code, is as the locator
// gave it.
func countryName(country string) string {
	if len(country) == 2 && strings.IndexFunc(country, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') }) < 0 {
		if name, ok := countryNames[strings.ToUpper(country)]; ok {
			return name
		}
	}

	return country
}

// WhenShown is At as the email shows it, as the PHP package's
// SecurityNotice::whenFor() with an English locale: Carbon's llll, such as
// "Thu, Dec 3, 2026 7:41 PM", in Timezone, or UTC without one. Each notice
// is made for the one person it goes to, so it takes no notifiable. A
// notice with no At shows When.
func (n SecurityNotice) WhenShown() string {
	if n.At.IsZero() {
		return n.When
	}

	return n.At.In(cmp.Or(n.Timezone, time.UTC)).Format(noticeTimeLayout)
}

// noticeTimeLayout is Carbon's llll in English, which is also the PHP
// package's toDayDateTimeString().
const noticeTimeLayout = "Mon, Jan 2, 2006 3:04 PM"

// Build returns Keyring's own email for the notice, as the PHP package's
// SecurityNotice::toMail() builds its lines: the Greeting when it has one,
// the intro, when, the device, where it was and the IP address (those it
// has), the button when it has one, what to do if it wasn't the user, and
// who to contact. A plain-text body, its lines a blank line apart, and an
// HTML one with everything escaped. The PHP package's email wraps the same
// lines in Laravel's notification layout (Laravel's "Hello!" when there's
// no name, a sign-off and the button's URL again), which is Laravel's and
// not Keyring's.
func (n SecurityNotice) Build(context.Context) mail.Message {
	text, htmlLines := opening(n.Greeting)
	text = append(text, n.Intro())
	htmlLines = append(htmlLines, paragraph(n.Intro()))

	for _, detail := range [][2]string{{"When", n.WhenShown()}, {"Device", n.Device}, {"Location", n.Place()}, {"IP address", n.IP}} {
		if detail[1] == "" {
			continue
		}
		line := detail[0] + ": " + detail[1]
		text = append(text, line)
		htmlLines = append(htmlLines, paragraph(line))
	}

	if n.URL != "" && n.Action() != "" {
		text = append(text, n.Action()+": "+n.URL)
		htmlLines = append(htmlLines, `<p><a href="`+html.EscapeString(n.URL)+`">`+html.EscapeString(n.Action())+`</a></p>`)
	}

	text = append(text, n.IfNotYou())
	htmlLines = append(htmlLines, paragraph(n.IfNotYou()))

	if n.Contact != "" {
		const line = "If this wasn't you and you need help, contact us:"
		text = append(text, line+" "+n.Contact)
		if href := contactHref(n.Contact); href != "" {
			htmlLines = append(htmlLines, "<p>"+html.EscapeString(line)+` <a href="`+html.EscapeString(href)+`">`+html.EscapeString(n.Contact)+"</a></p>")
		} else {
			htmlLines = append(htmlLines, paragraph(line+" "+n.Contact))
		}
	}

	return mail.Message{
		Subject: n.Subject(),
		Text:    strings.Join(text, "\n\n"),
		HTML:    strings.Join(htmlLines, "\n"),
	}
}

// paragraph is text as an HTML paragraph that shows it as it is.
func paragraph(text string) string {
	return "<p>" + html.EscapeString(text) + "</p>"
}

// opening is the start of an email's plain-text and HTML lines: the
// greeting, when there's one, as the PHP package's MailText::message()
// opens with it. It's the application's text, so it's escaped like any
// other line.
func opening(greeting string) (text, htmlLines []string) {
	if greeting == "" {
		return nil, nil
	}

	return []string{greeting}, []string{paragraph(greeting)}
}

// GreetUsing greets the reader of every email Keyring builds by name:
// "Hello Taylor," where the email had no greeting, as the PHP package's
// Keyring::greetUsing(). greet gets who the email is for, the user, or nil
// and the bare address for the emails sent to one (the PHP package's
// AnonymousNotifiable), and returns the name, or "" for no greeting, which
// is also what every email has until it's given one. A later one replaces
// it. Give no name until the user's address is verified: anyone can
// register with someone else's address, and a name of their own.
//
// It covers the security notices and the emails a flow needs alike:
// verification_code, confirm_email_change, email_change_notice,
// email_address_in_use and already_registered. The reset and verification
// links have Laravel's wording, which Keyring's own emails for them keep,
// so they're greeted only by an [Notifications.AccountMail] of the
// application's own, with [AccountEmail.Greeting]. Don't look a name up
// from a bare address: the copy of email_change_reverted sent to the new
// address may be read by whoever took over the account.
func (k *Keyring[U]) GreetUsing(greet func(ctx context.Context, user *U, address string) string) *Keyring[U] {
	k.greeter = greet

	return k
}

// Greeting is the greeting for who an email is for ("Hello Taylor,"), or
// "" without a name, as the PHP package's Keyring::greeting(): user is nil
// for a bare address. The name is the application's text, often typed by
// the user, so it's cut to one line of 100 characters, which any real name
// fits, without control or format characters: plain text, to escape
// wherever it's shown. A greet that panics is
// reported and gives no greeting, so the email still goes.
func (k *Keyring[U]) Greeting(ctx context.Context, user *U, address string) string {
	if k.greeter == nil {
		return ""
	}

	name := func() (name string) {
		defer func() {
			if recovered := recover(); recovered != nil {
				laravel.Report(ctx, fmt.Errorf("%w: %v", errGreetingPanicked, recovered))
				name = ""
			}
		}()

		return k.greeter(ctx, user, address)
	}()

	if name = greetingName(name); name == "" {
		return ""
	}

	return "Hello " + name + ","
}

// errGreetingPanicked is reported when GreetUsing's function panics.
var errGreetingPanicked = errors.New("keyring: the GreetUsing function panicked, so the email has no greeting")

// greetingName is a name as the PHP package's greeting() takes it:
// Str::limit(Str::squish(mb_scrub($name)), 100), so its spaces are
// squished before it's counted, and a name cut short ends in "...".
func greetingName(name string) string {
	name = squished(withoutControls(scrubbed(name)))
	if cut := limited(name, 100); cut != name {
		return cut + "..."
	}

	return name
}

// withoutControls is a name without control or format characters, such
// as a bidi override that would make the greeting read backwards, or an
// invisible space: whitespace becomes a space first, and the zero-width
// joiner and non-joiner stay, as Persian and Indic names and emoji need
// them.
func withoutControls(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case r == '\u200C' || r == '\u200D':
			return r
		case unicode.In(r, unicode.Cc, unicode.Cf):
			return -1
		}

		return r
	}, name)
}

// squished is text as Laravel's Str::squish() leaves it: trimmed as
// Str::trim() trims it, and each run of whitespace within it one space.
func squished(text string) string {
	return strings.Join(strings.FieldsFunc(laravelTrimmed(text), func(r rune) bool {
		return unicode.IsSpace(r) || r == 'ㅤ' || r == 'ᅠ'
	}), " ")
}

// contactHref is where the support contact links to, as the PHP package's
// MailText::contact(): an address as mailto:, a web page as it is, and
// anything else, like a phone number, not at all.
func contactHref(contact string) string {
	odd := strings.ContainsFunc(contact, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("<>()", r) })
	if odd {
		return ""
	}
	if name, domain, ok := strings.Cut(contact, "@"); ok && name != "" && strings.Contains(domain, ".") && !strings.Contains(contact, "://") {
		return "mailto:" + contact
	}
	if strings.HasPrefix(contact, "https://") || strings.HasPrefix(contact, "http://") {
		return contact
	}

	return ""
}

// notify sends the user a security notice of its type, as the PHP
// package's SendSecurityNotifications::send(): unless the application
// turned the type off, the user has no address, or they've been sent
// Limits.Notices of this type in the last Limits.NoticesPer. notice has
// what's particular to it (its URL, or a sign-in method's Name); when it happened, the request's
// device and IP address and the support contact are filled in here.
//
// The email is queued, as the PHP package queues its notices once any open
// transaction commits (Laravel for Go's queue waits for the commit itself), so
// a change that's rolled back is never announced. Nothing here fails what
// it's about: an email that can't be built or queued, or a count that
// can't be kept, is reported. Nor does a panic anywhere in it, such as a
// mailable whose Build panics as it's queued: it's reported, and whatever
// it's about carries on. A user whose address isn't verified, where
// Features.EmailVerification is on, is sent nothing, unless what it's about
// proves the address (addressProven), as the PHP package leaves out a
// MustVerifyEmail user who hasn't verified theirs: anyone can register
// someone else's address, and its owner shouldn't hear of an account that
// isn't theirs.
func (k *Keyring[U]) notify(ctx context.Context, user *U, notice SecurityNotice) {
	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(ctx, fmt.Errorf("%w: the %s notice: %v", errNoticePanicked, notice.Type, recovered))
		}
	}()

	if !k.config.Notifications.sends(notice.Type) {
		return
	}
	if !notice.addressProven && !k.addressVerified(user) {
		return
	}
	to := recipientOf(user)
	if to.Email == "" {
		return
	}
	notice.Greeting = k.Greeting(ctx, user, to.Email)

	notice.Timezone = k.timezoneOf(ctx, user)
	k.sendNotice(ctx, to, noticeKey(notice.Type, accountOf(k.config, user)), notice, true)
}

// TimezoneUsing shows the time in each user's security emails in the
// timezone timezone gives for them, such as their own, as the PHP
// package's SecurityNotice::timezoneUsing(). It's asked as the notice is
// queued, in the request, since the email is made there. A blank answer
// means UTC, the timezone the notices are made in, and so does one that
// isn't a timezone, which is reported, and the email still goes. The
// copies sent to an address the account no longer has aren't for a user,
// so they're in UTC, as the PHP package's AnonymousNotifiable has no
// timezone.
func (k *Keyring[U]) TimezoneUsing(timezone func(ctx context.Context, user *U) string) *Keyring[U] {
	k.noticeTimezone = timezone

	return k
}

// timezoneOf is the timezone the user's notices show their time in:
// TimezoneUsing's answer, or nil for UTC. One that isn't a timezone, or a
// callback that panics, is reported, as the PHP package's rescue() does.
func (k *Keyring[U]) timezoneOf(ctx context.Context, user *U) (location *time.Location) {
	if k.noticeTimezone == nil {
		return nil
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(ctx, fmt.Errorf("%w: the timezone from TimezoneUsing: %v", errNoticePanicked, recovered))
			location = nil
		}
	}()

	name := strings.TrimSpace(k.noticeTimezone(ctx, user))
	if name == "" {
		return nil
	}

	// LoadLocation reads "Local" as the server's own, which PHP doesn't know.
	location, err := time.LoadLocation(name)
	if err != nil || name == "Local" {
		laravel.Report(ctx, fmt.Errorf("%w: %q", errUnknownTimezone, name))

		return nil
	}

	return location
}

// errUnknownTimezone is reported when TimezoneUsing gives a timezone that
// doesn't exist, and the email goes in UTC.
var errUnknownTimezone = errors.New("keyring: TimezoneUsing gave a timezone that doesn't exist")

// notifyAddress sends a security notice to a bare address rather than a
// user, as the PHP package's Notification::route('mail', ...): the old
// address once a change moved the account off it, say. Counted under the
// address, as the PHP package's recipient() keys an AnonymousNotifiable.
// Without describeRequest it leaves out the request's device, IP address
// and location, for an address that may be whoever took the account. A panic
// is reported, as notify's.
func (k *Keyring[U]) notifyAddress(ctx context.Context, address string, notice SecurityNotice, describeRequest bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(ctx, fmt.Errorf("%w: the %s notice: %v", errNoticePanicked, notice.Type, recovered))
		}
	}()

	if address == "" || !k.config.Notifications.sends(notice.Type) {
		return
	}

	notice.Greeting = k.Greeting(ctx, nil, address)
	sum := sha1.Sum([]byte(notice.Type + "|mail:" + strings.ToLower(address)))
	k.sendNotice(ctx, mail.Address{Email: address}, "keyring-notice:"+hex.EncodeToString(sum[:]), notice, describeRequest)
}

// sendNotice counts and queues a notice to an address, filling in when it
// happened, the request's device, IP address and location (with
// describeRequest) and the support contact. The locator is only asked
// here, so a notice that's off asks nothing.
func (k *Keyring[U]) sendNotice(ctx context.Context, to mail.Address, key string, notice SecurityNotice, describeRequest bool) {
	// A few of each type, however often the event comes. The security log
	// still has every one. A count that can't be kept sends the notice all
	// the same: missing one is worse than one too many.
	if limit := k.config.Limits.Notices; limit > 0 {
		refused, err := tooManyAttempts(ctx, key, int64(limit))
		if err != nil {
			laravel.Report(ctx, err)
		}
		if refused {
			return
		}
		if _, err := hit(ctx, key, k.config.Limits.NoticesPer); err != nil {
			laravel.Report(ctx, err)
		}
	}

	at := date.Now(ctx).UTC().Truncate(time.Second)
	notice.At = at
	notice.When = at.Format("Mon, Jan 2, 2006 3:04 PM")
	if describeRequest {
		notice.Device = cleanLine(k.describeDevice(ctx, userAgentOf(ctx)))
		if ip := k.visitorOf(ctx).ip; ip != nil {
			if cleaned := cleanRecordedIP(*ip); cleaned != nil {
				notice.IP = *cleaned
			}
		}
		notice.Location = noticeLocation(k.locationOf(ctx))
	}
	notice.Name = cleanLine(notice.Name)
	notice.Reasons = cleanLine(notice.Reasons)
	notice.Contact = k.config.SupportContact

	mailable, err := k.noticeMail(ctx, notice)
	if err == nil {
		err = mail.To(to).Queue(ctx, mailable)
	}
	if err != nil {
		laravel.Report(ctx, fmt.Errorf("keyring: the %s notice couldn't be queued: %w", notice.Type, err))
	}
}

// noticeLocation is the part of where the locator placed the request that
// a notice keeps: the town, region and country the email names, as
// placePart keeps them, as the PHP package's
// SendSecurityNotifications::locationOf() does. Coordinates, and whatever
// else a locator returns, would otherwise sit on the queue. Nil when
// nothing's left.
func noticeLocation(located Location) Location {
	var kept Location
	for _, field := range located {
		if field.Key != "city" && field.Key != "region" && field.Key != "country" {
			continue
		}
		if text, ok := field.Value.(string); ok {
			if part, ok := placePart(field.Key, text); ok {
				kept = append(kept, MetaField{Key: field.Key, Value: part})
			}
		}
	}

	return kept
}

// placePart is a part of a location as the email may show it, and false
// to leave it out, as the PHP package's placePart(). A header locator's
// parts come from the request, so they're held to what a place name looks
// like, the same in every port: one line, without control or formatting
// characters (bar the zero-width joiners some scripts need), and not
// blank. A country is a two-letter code, so Cloudflare's "T1" for Tor,
// which names no place a reader would know, is left out; the risk
// signals, which read the locator themselves, still see it. A town or
// region is at most 64 characters, and nothing a mail app might show as a
// link or an address: no "/", ":" or "@", and no dot between letters or
// digits, as in a domain.
func placePart(field, value string) (string, bool) {
	value = cleanLine(strings.Map(func(r rune) rune {
		if (unicode.Is(unicode.Cc, r) && !strings.ContainsRune("\t\n\v\f\r", r)) || (unicode.Is(unicode.Cf, r) && r != '\u200C' && r != '\u200D') {
			return -1
		}

		return r
	}, scrubbed(value)))

	if field == "country" {
		return value, len(value) == 2 && strings.IndexFunc(value, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') }) < 0
	}

	return value, value != "" && utf8.RuneCountInString(value) <= 64 && !strings.ContainsAny(value, "/:@") && !domainShaped(value)
}

// domainShaped reports whether text has a dot between two letters, digits
// or underscores, as a domain does.
func domainShaped(text string) bool {
	word := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' }
	runes := []rune(text)
	for i := 1; i+1 < len(runes); i++ {
		if runes[i] == '.' && word(runes[i-1]) && word(runes[i+1]) {
			return true
		}
	}

	return false
}

// noticeMail is the notice's email: the application's own from
// Notifications.Mail, or Keyring's. One of the application's that panics
// or gives none is an error.
func (k *Keyring[U]) noticeMail(ctx context.Context, notice SecurityNotice) (mailable mail.Mailable, err error) {
	if k.config.Notifications.Mail == nil {
		return notice, nil
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			mailable, err = nil, fmt.Errorf("%w: it panicked: %v", errNoticeMail, recovered)
		}
	}()

	if mailable = k.config.Notifications.Mail(ctx, notice); mailable == nil {
		return nil, fmt.Errorf("%w: it gave no email for the %s notice", errNoticeMail, notice.Type)
	}

	return mailable, nil
}

// errNoticeMail is reported when Notifications.Mail gives no email.
var errNoticeMail = errors.New("keyring: Notifications.Mail gave no email")

// errNoticePanicked is reported when sending a notice, or making its link,
// panics.
var errNoticePanicked = errors.New("keyring: a security notice panicked")

// noticeKey is the cache key the notices of a type sent to an account are
// counted under, in the shape of the PHP package's Throttle::notifying():
// the SHA-1 of the type and the account, as type:ID. The PHP package names
// the account by its class ($user::class), and Keyring for Go by
// Config.AuthenticatableType, which is set to the user model's morph class.
// The two are the same by default (App\Models\User), so both sides count
// one account's notices under one key. When the PHP application maps the
// class to another name (Relation::morphMap), AuthenticatableType is that
// name while the PHP package still keys on the class, so each side counts
// its own notices to the account against its own cap.
func noticeKey(kind string, owner account) string {
	sum := sha1.Sum([]byte(kind + "|" + owner.kind + ":" + strconv.FormatInt(owner.id, 10)))

	return "keyring-notice:" + hex.EncodeToString(sum[:])
}

// recipientOf is where the user's email goes: the user's own MailAddress
// when the type has one (mail.Recipient), as a Laravel model's
// routeNotificationForMail() would say, or else their Email.
func recipientOf[U any](user *U) mail.Address {
	if recipient, ok := any(user).(mail.Recipient); ok {
		return recipient.MailAddress()
	}

	return mail.Address{Email: emailOf(user)}
}

// userAgentOf is the user agent of the request ctx is about, as it was
// sent, or as Keyring keeps it when ctx isn't the request itself.
func userAgentOf(ctx context.Context) string {
	if r, ok := ctx.(*web.Request); ok {
		return r.Header.Get("User-Agent")
	}
	if agent := visitorOf(ctx).userAgent; agent != nil {
		return *agent
	}

	return ""
}

// cleanLine is a value as one capped line, whatever the application does
// with it, as the PHP package's SendSecurityNotifications::clean():
// Str::squish(Str::limit(mb_scrub($value), 500)), which cuts it to 500
// columns with "..." after, then trims it and makes each run of
// whitespace one space.
func cleanLine(value string) string {
	value = scrubbed(value)
	if cut := limited(value, 500); cut != value {
		value = cut + "..."
	}

	return strings.Join(strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || r == 'ㅤ' || r == 'ᅠ'
	}), " ")
}

// linkRoot is where the links in Keyring's emails start, without a
// trailing slash: Config.LinkRoot's answer, or APP_URL.
func (k *Keyring[U]) linkRoot(ctx context.Context) string {
	root := ""
	if k.config.LinkRoot != nil {
		root = k.config.LinkRoot(ctx)
	} else {
		root = config.From(ctx).App.URL
	}

	return strings.TrimRight(root, "/")
}

// reportLink is the signed "this wasn't me" link to a device, as the PHP
// package's Device::revokeUrl(): the report page's path, by its route's
// name wherever the application placed Keyring's routes, signed relative
// to the site, good for Devices.ReportLinkFor, after the link root. A
// panic making it, such as Config.LinkRoot's, is returned as an error.
func (k *Keyring[U]) reportLink(ctx context.Context, device string) (link string, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			link, err = "", fmt.Errorf("%w: the \"this wasn't me\" link: %v", errNoticePanicked, recovered)
		}
	}()

	path := k.config.Prefix + "/devices/" + url.PathEscape(device) + "/report"
	if routed, err := urls.Route(ctx, "keyring.devices.report", "device", device); err == nil {
		if parsed, err := url.Parse(routed); err == nil {
			path = parsed.EscapedPath()
		}
	}

	signed, err := signLink(ctx, path, date.Now(ctx).Add(k.config.Devices.ReportLinkFor))
	if err != nil {
		return "", err
	}

	return k.linkRoot(ctx) + signed, nil
}

// noticedNewDevice emails the user about a sign in from a browser the
// account hadn't used, with the "this wasn't me" link that signs that
// device out, as the PHP package's SendSecurityNotifications::newDevice().
// A link that can't be made (no APP_KEY, or a LinkRoot that panics) is
// reported, and the notice goes without it.
func (k *Keyring[U]) noticedNewDevice(ctx context.Context, e NewDeviceSignedIn[U]) error {
	notice := SecurityNotice{Type: "new_device"}
	link, err := k.reportLink(ctx, e.DeviceID)
	if err != nil {
		laravel.Report(ctx, err)
	} else {
		notice.URL = link
	}
	k.notify(ctx, e.User, notice)

	return nil
}

// noticedUnrecordedDevice emails the user the same notice about a browser
// the account hadn't used, when "remember me" brought a session back on
// one it had no room to record, as the PHP package's
// SendSecurityNotifications::unrecordedDevice(): with no "this wasn't me"
// link, as there's no device for it to sign out.
func (k *Keyring[U]) noticedUnrecordedDevice(ctx context.Context, e UnrecordedDeviceSignedIn[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "new_device"})

	return nil
}

// noticedPasswordChange tells the user their password was changed, as the
// PHP package's notice on PasswordChanged.
func (k *Keyring[U]) noticedPasswordChange(ctx context.Context, e PasswordChanged[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "password_changed"})

	return nil
}

// noticedPasswordRemoval tells the user their password was removed, as
// the PHP package's notice on PasswordRemoved.
func (k *Keyring[U]) noticedPasswordRemoval(ctx context.Context, e PasswordRemoved[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "password_removed"})

	return nil
}

// noticedPasswordReset tells the user their password was changed, after a
// reset, as the PHP package's notice on PasswordReset: the link went to
// the account's address, so whoever finished the reset reads that
// mailbox, and it's told even if nobody verified it before. Not when the
// account's address has changed since the link went out (notProven).
func (k *Keyring[U]) noticedPasswordReset(ctx context.Context, e PasswordReset[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "password_changed", addressProven: e.proven != notProven})

	return nil
}

// noticedPasswordOutcome tells the user a reset or change of their password
// may have gone through. One from a reset goes to an address that isn't
// verified too, as the reset's own notice does: the link went there.
func (k *Keyring[U]) noticedPasswordOutcome(ctx context.Context, e PasswordOutcomeUnknown[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "password_outcome_unknown", addressProven: e.Via == string(viaReset)})

	return nil
}

// noticedAuthenticatorRemoval tells the user a sign-in method was taken
// off their account, naming it.
func (k *Keyring[U]) noticedAuthenticatorRemoval(ctx context.Context, e AuthenticatorRemoved[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "authenticator_removed", Name: e.Name})

	return nil
}

// noticedAuthenticatorAddition tells the user a sign-in method was added,
// naming it, with a button to their sign-in methods where the application
// has a page for them, as the PHP package's notice on AuthenticatorAdded:
// one added recently can always be removed, so the owner can take away one
// they didn't add.
func (k *Keyring[U]) noticedAuthenticatorAddition(ctx context.Context, e AuthenticatorAdded[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "authenticator_added", Name: e.Name, URL: k.authenticatorsPage(ctx)})

	return nil
}

// noticedRisk tells the user the risk signals found something unusual,
// with each finding's reason, when the answer to it notifies, as the PHP
// package's SendSecurityNotifications::riskAssessed().
func (k *Keyring[U]) noticedRisk(ctx context.Context, e RiskAssessed[U]) error {
	if e.Action.Notify {
		k.notify(ctx, e.User, SecurityNotice{Type: "suspicious_activity", Reasons: strings.Join(e.Risk.Reasons(), " ")})
	}

	return nil
}

// noticedEmailChange tells the user their address changed, at the new
// address, and the old one its own copy, as the PHP package's
// SendSecurityNotifications::emailChanged().
func (k *Keyring[U]) noticedEmailChange(ctx context.Context, e EmailChanged[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "email_changed"})
	k.notifyAddress(ctx, e.Change.Previous, SecurityNotice{Type: "email_changed"}, true)

	return nil
}

// noticedEmailChangeRevert tells the user a change of their address was
// undone, and the new address too when the change had applied, as the PHP
// package's SendSecurityNotifications::emailChangeReverted(): only a
// change that applied ever gave that address the account. That address
// may be whoever took the account, so its copy leaves out the owner's
// device, IP address and location.
func (k *Keyring[U]) noticedEmailChangeRevert(ctx context.Context, e EmailChangeReverted[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "email_change_reverted"})
	if e.Change.AppliedAt != nil {
		k.notifyAddress(ctx, e.Change.Email, SecurityNotice{Type: "email_change_reverted"}, false)
	}

	return nil
}

// noticedRecoveryCodes tells the user a new set of recovery codes was
// made, with the same button, as the PHP package's notice on
// RecoveryCodesGenerated.
func (k *Keyring[U]) noticedRecoveryCodes(ctx context.Context, e RecoveryCodesGenerated[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "recovery_codes_generated", URL: k.authenticatorsPage(ctx)})

	return nil
}

// noticedFactorFailed tells the user a later step of a sign in failed
// once the first had passed: after the password it says the password was
// used; after another first step, such as a linked identity provider, it
// names that sign-in method instead, as the PHP package's
// SendSecurityNotifications::factorFailed().
func (k *Keyring[U]) noticedFactorFailed(ctx context.Context, e FactorFailed[U]) error {
	if e.User == nil || !e.AfterFirstFactor() || !k.config.Notifications.sends("second_factor_failed") {
		return nil
	}

	notice := SecurityNotice{Type: "second_factor_failed"}
	if !e.AfterPassword() {
		notice.Name = k.firstFactorName(ctx, e.User, e.FirstFactor, e.firstAuthenticator)
	}
	k.notify(ctx, e.User, notice)

	return nil
}

// firstFactorName is what the user calls the sign-in method a sign in's
// first step used, such as "Google (taylor@example.com)", as the PHP
// package's SendSecurityNotifications::nameOf(): the authenticator's name,
// else the user's first authenticator of that factor, else the primary
// factor's default name, else the factor's key.
func (k *Keyring[U]) firstFactorName(ctx context.Context, user *U, factor, authenticatorID string) string {
	authenticators, err := loadAuthenticators(ctx, k.config, accountOf(k.config, user), false)
	if err != nil {
		laravel.Report(ctx, err)
	} else {
		matched := false
		if authenticatorID != "" {
			for _, a := range authenticators {
				if a.ID == authenticatorID {
					matched = true
					if name := cleanLine(a.Name); name != "" {
						return name
					}
					break
				}
			}
		}
		if !matched {
			for _, a := range authenticators {
				if a.Factor == factor {
					if name := cleanLine(a.Name); name != "" {
						return name
					}
				}
			}
		}
	}
	if primary := k.primaryFactor(factor); primary != nil {
		if name := cleanLine(primary.DefaultName); name != "" {
			return name
		}
	}
	if name := cleanLine(factor); name != "" {
		return name
	}

	return factor
}

// noticedRecoveryCodeUsed tells the user a recovery code was used and how
// many are left, as the PHP package's SendSecurityNotifications::recoveryCodeUsed().
func (k *Keyring[U]) noticedRecoveryCodeUsed(ctx context.Context, e RecoveryCodeUsed[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "recovery_code_used", Remaining: e.Remaining})

	return nil
}

// noticedClone tells the user a security key or passkey answered with an
// out-of-date counter, naming it, as the PHP package's
// SendSecurityNotifications::cloneSuspected(). Off until listed in
// Notifications.On.
func (k *Keyring[U]) noticedClone(ctx context.Context, e CloneSuspected[U]) error {
	k.notify(ctx, e.User, SecurityNotice{Type: "clone_suspected", Name: e.Name})

	return nil
}

// noticedAccountLocked tells the user too many failed attempts locked
// their account, with a button to the reset password page when the
// application has one, as the PHP package's
// SendSecurityNotifications::accountLocked().
//
// It's dispatched in the middle of a refused sign in, which has to take
// as long for an account as for a name nobody has. With the sync queue,
// queuing the email would send it before the answer, past the timebox, so
// it runs off the request's goroutine (r.Background) instead, keeping the
// request's address, browser and location.
func (k *Keyring[U]) noticedAccountLocked(ctx context.Context, e AccountLocked[U]) error {
	if e.User == nil || !k.config.Notifications.sends("account_locked") {
		return nil
	}

	send := func(ctx context.Context, user *U) {
		k.notify(ctx, user, SecurityNotice{Type: "account_locked", URL: k.resetPasswordPage(ctx)})
	}
	if r, ok := ctx.(*web.Request); ok {
		copied := *e.User
		r.Background(func(ctx context.Context) error {
			send(ctx, &copied)

			return nil
		})

		return nil
	}
	send(ctx, e.User)

	return nil
}

// resetPasswordPage is the application's forgotten password page, by the
// route named password.request, or "" when the application has none, as
// the PHP package's Route::has('password.request'). A link root that
// panics is reported, and the notice goes without the button.
func (k *Keyring[U]) resetPasswordPage(ctx context.Context) (page string) {
	if !urls.Has(ctx, "password.request") {
		return ""
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(ctx, fmt.Errorf("%w: the reset password page: %v", errNoticePanicked, recovered))
			page = ""
		}
	}()

	return k.linkTo(ctx, "password.request", "/forgot-password")
}

// authenticatorsPage is the application's page for sign-in methods, as the
// PHP package's Url::page() makes it of authenticators_url: a full URL as
// it is, a path after the link root, and "" when there's none. A link root
// that panics is reported, and the notice goes without the button.
func (k *Keyring[U]) authenticatorsPage(ctx context.Context) (page string) {
	configured := k.config.AuthenticatorsURL
	if configured == "" {
		return ""
	}
	if parsed, err := url.Parse(configured); err == nil && parsed.Scheme != "" {
		return configured
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(ctx, fmt.Errorf("%w: the sign-in methods page: %v", errNoticePanicked, recovered))
			page = ""
		}
	}()

	return k.linkRoot(ctx) + "/" + strings.TrimLeft(configured, "/")
}
