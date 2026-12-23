package password

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
)

// PWD-POL-1. One validator for every place a person sets a password (D5). The
// policy is deployment-wide and set by a server administrator (D1); the rules
// that are always on cost a legitimate user nothing (D2).

const (
	// MaxPasswordLen is the fixed upper bound, in characters (D2).
	MaxPasswordLen = 128
	// MaxConfigurableMinLen is the highest minimum an administrator may set.
	MaxConfigurableMinLen = 64
)

// Policy is the administrator-set part of the rules. The zero value is not
// valid; use DefaultPolicy.
type Policy struct {
	MinLength                int
	RequireLettersAndNumbers bool
}

// DefaultPolicy applies when no administrator has saved one.
var DefaultPolicy = Policy{MinLength: MinPasswordLen}

// Valid reports whether an administrator may save p.
func (p Policy) Valid() bool {
	return p.MinLength >= MinPasswordLen && p.MinLength <= MaxConfigurableMinLen
}

// Context is what is known about the person setting the password. Empty fields
// are skipped (D4).
type Context struct {
	Email string
	Name  string
}

// Rule names a failed check. The strings are stable: they travel to clients.
type Rule string

const (
	RuleTooShort        Rule = "too_short"
	RuleTooLong         Rule = "too_long"
	RuleLettersNumbers  Rule = "letters_and_numbers"
	RuleCommon          Rule = "common"
	RuleContainsAccount Rule = "contains_account"
)

// Failure is one failed rule and the sentence a person reads.
type Failure struct {
	Rule    Rule
	Message string
}

// Validate returns every rule pw fails, in a fixed order, or nil.
func Validate(pw string, p Policy, c Context) []Failure {
	if !p.Valid() {
		p = DefaultPolicy
	}
	var out []Failure
	n := utf8.RuneCountInString(pw)
	switch {
	case n < p.MinLength:
		out = append(out, Failure{RuleTooShort, fmt.Sprintf("Use at least %d characters.", p.MinLength)})
	case n > MaxPasswordLen:
		out = append(out, Failure{RuleTooLong, fmt.Sprintf("Use at most %d characters.", MaxPasswordLen)})
	}
	if p.RequireLettersAndNumbers && !(hasLetter(pw) && hasDigit(pw)) {
		out = append(out, Failure{RuleLettersNumbers, "Use both letters and numbers."})
	}
	if isPredictable(pw) {
		out = append(out, Failure{RuleCommon, "This password is too common or easy to guess. Choose a less predictable one."})
	}
	if containsAccount(pw, c) {
		out = append(out, Failure{RuleContainsAccount, "Do not use your email name or your name in the password."})
	}
	return out
}

// Refusal turns failures into the API error (D7): 400 weak_password, the first
// failure as the message, every failure in details. nil when nothing failed.
func Refusal(failures []Failure) error {
	if len(failures) == 0 {
		return nil
	}
	e := apierr.BadRequest("weak_password", failures[0].Message)
	for _, f := range failures {
		e.Details = append(e.Details, apierr.Detail{Field: "password", Message: f.Message})
	}
	return e
}

// Check is Validate followed by Refusal.
func Check(pw string, p Policy, c Context) error {
	return Refusal(Validate(pw, p, c))
}

func hasLetter(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) {
			return true
		}
	}
	return false
}

func hasDigit(s string) bool {
	for _, r := range s {
		if unicode.IsDigit(r) {
			return true
		}
	}
	return false
}

// normalize lowercases and drops whitespace, so "Pass Word 1234" is compared as
// "password1234".
func normalize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if !unicode.IsSpace(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

var leet = strings.NewReplacer("@", "a", "4", "a", "0", "o", "1", "i", "!", "i", "3", "e", "$", "s", "5", "s", "7", "t", "+", "t")

func deleet(s string) string { return leet.Replace(s) }

// core strips leading and trailing characters that are not letters, before
// de-leeting, so "P@ssw0rd2026!" becomes "p@ssw0rd" and then "password".
func core(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return !unicode.IsLetter(r) })
}

func isPredictable(pw string) bool {
	s := normalize(pw)
	if s == "" {
		return false
	}
	if _, ok := commonPasswords[s]; ok {
		return true
	}
	if _, ok := commonPasswords[deleet(s)]; ok {
		return true
	}
	if repeatedUnit(s) || inSequence(s) {
		return true
	}
	c := deleet(core(s))
	if c == "" {
		return false // no letters at all: length and the sequence checks decide
	}
	if _, ok := commonWords[c]; ok {
		return true
	}
	if repeatedUnit(c) {
		if _, ok := commonWords[c[:unitLen(c)]]; ok {
			return true
		}
	}
	return false
}

// repeatedUnit reports whether s is a unit of at most 8 characters repeated
// to fill it: "aaaaaaaaaaaa", "abcabcabcabc", "passwordpassword".
func repeatedUnit(s string) bool {
	return unitLen(s) < len(s)
}

// unitLen is the length of the shortest unit (at most 8 bytes) that repeats to
// make s, or len(s) when there is none.
func unitLen(s string) int {
	for u := 1; u <= 8 && u <= len(s)/2; u++ {
		if len(s)%u != 0 {
			continue
		}
		if strings.Repeat(s[:u], len(s)/u) == s {
			return u
		}
	}
	return len(s)
}

var sequences = []string{
	"abcdefghijklmnopqrstuvwxyz",
	"01234567890123456789",
	"qwertyuiop[]\\",
	"asdfghjkl;'",
	"zxcvbnm,./",
	"`1234567890-=",
	"!@#$%^&*()_+",
	"qwertyuiopasdfghjklzxcvbnm",
	"1q2w3e4r5t6y7u8i9o0p",
	"q1w2e3r4t5y6u7i8o9p0",
	"qazwsxedcrfvtgbyhnujmikolp",
	"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
	"zaq1xsw2cde3vfr4bgt5nhy6mju7",
}

// inSequence reports whether s is a run of the alphabet, the digits or a
// keyboard row, forwards or backwards.
func inSequence(s string) bool {
	r := reverse(s)
	for _, seq := range sequences {
		if strings.Contains(seq, s) || strings.Contains(seq, r) {
			return true
		}
	}
	return false
}

func reverse(s string) string {
	b := []rune(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// containsAccount reports whether the password holds the email's local part,
// a word of it, or a word of the name, of four or more characters (D4).
func containsAccount(pw string, c Context) bool {
	s := normalize(pw)
	d := deleet(s)
	var parts []string
	if at := strings.IndexByte(c.Email, '@'); at > 0 {
		local := strings.ToLower(c.Email[:at])
		parts = append(parts, local)
		parts = append(parts, splitWords(local)...)
	}
	parts = append(parts, splitWords(strings.ToLower(c.Name))...)
	for _, p := range parts {
		if utf8.RuneCountInString(p) < 4 {
			continue
		}
		if strings.Contains(s, p) || strings.Contains(d, p) {
			return true
		}
	}
	return false
}

func splitWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}
