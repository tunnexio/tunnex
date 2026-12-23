package password

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
)

func rules(f []Failure) []Rule {
	out := make([]Rule, 0, len(f))
	for _, x := range f {
		out = append(out, x.Rule)
	}
	return out
}

func has(f []Failure, r Rule) bool {
	for _, x := range f {
		if x.Rule == r {
			return true
		}
	}
	return false
}

func TestValidateAcceptsReasonablePasswords(t *testing.T) {
	for _, pw := range []string{
		"blue-coffee-mug-42",
		"correct horse battery staple ok",
		"Lantern7River!Quiet",
		"mangoes ripen in may 1987",
		"zq8#Lm2!vR4@xT",
		strings.Repeat("ab1", 42) + "z", // 127 chars, not one repeated unit
	} {
		if f := Validate(pw, DefaultPolicy, Context{Email: "asha.rao@example.com", Name: "Asha Rao"}); f != nil {
			t.Errorf("%q refused: %v", pw, rules(f))
		}
	}
}

func TestValidateLengthCountsCharactersNotBytes(t *testing.T) {
	// Eleven Devanagari letters are 33 bytes. Bytes would pass; characters do not.
	eleven := "कखगघङचछजझञट"
	if f := Validate(eleven, DefaultPolicy, Context{}); !has(f, RuleTooShort) {
		t.Fatalf("11 characters accepted: %v", rules(f))
	}
	twelve := eleven + "ठ"
	if f := Validate(twelve, DefaultPolicy, Context{}); has(f, RuleTooShort) {
		t.Fatalf("12 characters refused as short: %v", rules(f))
	}
}

func TestValidateMinimumAndMaximum(t *testing.T) {
	p := Policy{MinLength: 16}
	f := Validate("Lantern7River!Q", p, Context{}) // 15
	if !has(f, RuleTooShort) || f[0].Message != "Use at least 16 characters." {
		t.Fatalf("got %+v", f)
	}
	long := strings.Repeat("Lantern7River!Q", 9) // 135
	if f := Validate(long, DefaultPolicy, Context{}); !has(f, RuleTooLong) {
		t.Fatalf("135 characters accepted: %v", rules(f))
	}
}

func TestValidateInvalidPolicyFallsBackToDefault(t *testing.T) {
	for _, p := range []Policy{{}, {MinLength: 8}, {MinLength: 65}} {
		if f := Validate("short1", p, Context{}); !has(f, RuleTooShort) || f[0].Message != "Use at least 12 characters." {
			t.Errorf("policy %+v: %+v", p, f)
		}
	}
}

func TestValidateLettersAndNumbers(t *testing.T) {
	on := Policy{MinLength: 12, RequireLettersAndNumbers: true}
	for _, pw := range []string{"lantern river quiet", "4829 1736 5501 2"} {
		if f := Validate(pw, on, Context{}); !has(f, RuleLettersNumbers) {
			t.Errorf("%q passed letters-and-numbers: %v", pw, rules(f))
		}
	}
	if f := Validate("lantern river 7 quiet", on, Context{}); f != nil {
		t.Errorf("refused: %v", rules(f))
	}
	if f := Validate("lantern river quiet", DefaultPolicy, Context{}); f != nil {
		t.Errorf("letters-only refused with the rule off: %v", rules(f))
	}
}

func TestValidateRefusesCommonAndPredictable(t *testing.T) {
	for _, pw := range []string{
		"password1234", "Password1234", "PASSWORD 1234", "P@ssw0rd2026!",
		"passwordpassword", "123456789012", "210987654321", "qwertyuiop[]",
		"QWERTYUIOPASDF", "1q2w3e4r5t6y", "abcdefghijkl", "aaaaaaaaaaaa",
		"abcabcabcabc", "welcome@2026", "tunnex123456", "!!Tunnex2026!!",
		"admin1234567", "zxcvbnm12345", "iloveyou1234", "Sunshine2026!",
		"tunnextunnex", "correct horse battery staple",
	} {
		if f := Validate(pw, DefaultPolicy, Context{}); !has(f, RuleCommon) {
			t.Errorf("%q not refused as common: %v", pw, rules(f))
		}
	}
}

func TestValidateRefusesEmailAndName(t *testing.T) {
	c := Context{Email: "pawan.k-gupta@example.com", Name: "Pawan Kumar Gupta"}
	for _, pw := range []string{
		"pawan.k-gupta-99", "my-gupta-river-9", "KUMAR lantern 77", "Pawan2026Strong",
		"p@wan lantern river",
	} {
		if f := Validate(pw, DefaultPolicy, c); !has(f, RuleContainsAccount) {
			t.Errorf("%q not refused as containing the account: %v", pw, rules(f))
		}
	}
	// Words under four characters are not checked: "k" and a name like "Li".
	c2 := Context{Email: "li@example.com", Name: "Li Wu"}
	if f := Validate("lantern river li wu 7", DefaultPolicy, c2); has(f, RuleContainsAccount) {
		t.Errorf("short name parts refused: %v", rules(f))
	}
	// No context: the check is skipped.
	if f := Validate("pawan lantern river", DefaultPolicy, Context{}); has(f, RuleContainsAccount) {
		t.Errorf("refused without context: %v", rules(f))
	}
}

func TestRefusalIsWeakPasswordWithEveryRule(t *testing.T) {
	if Refusal(nil) != nil {
		t.Fatal("no failures must be no error")
	}
	err := Check("pawan123", Policy{MinLength: 12, RequireLettersAndNumbers: true}, Context{Email: "pawan@example.com"})
	var e *apierr.Error
	if !errors.As(err, &e) {
		t.Fatalf("not an apierr: %v", err)
	}
	if e.Status != 400 || e.Code != "weak_password" || e.Message != "Use at least 12 characters." {
		t.Fatalf("got %d %s %q", e.Status, e.Code, e.Message)
	}
	if len(e.Details) != 2 { // too short, contains account ("pawan123" has letters and digits)
		t.Fatalf("details: %+v", e.Details)
	}
	for _, d := range e.Details {
		if d.Field != "password" || d.Message == "" {
			t.Fatalf("detail: %+v", d)
		}
	}
}

func TestPolicyValid(t *testing.T) {
	for min, ok := range map[int]bool{11: false, 12: true, 40: true, 64: true, 65: false} {
		if (Policy{MinLength: min}).Valid() != ok {
			t.Errorf("min %d valid=%v", min, !ok)
		}
	}
}

// D5: every caller goes through Validate/Check. A bare length comparison
// outside this package is a call site that skipped the policy.
func TestNoBareLengthChecksOutsidePackage(t *testing.T) {
	root := filepath.Join("..", "..")
	bare := regexp.MustCompile(`len\([^)]*\)\s*<\s*password\.MinPasswordLen`)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bare.Match(b) {
			t.Errorf("%s compares a length with password.MinPasswordLen; call password.Check", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
