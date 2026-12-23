package password

// PWD-POL-1 D3. A short built-in list, compared after lowercasing and removing
// spaces. It is not a breached-password corpus (deferred to PWD-POL-2): the
// pattern checks in policy.go do most of the work for passwords of 12 or more
// characters, and this list catches what they miss.

// commonWords are refused on their own, repeated, or with only digits and
// symbols around them ("Password2026!", "welcome@123", "tunnextunnex").
var commonWords = toSet(
	"password", "passw0rd", "passwd", "pass", "welcome", "admin", "administrator",
	"root", "user", "guest", "login", "letmein", "changeme", "default", "secret",
	"qwerty", "azerty", "asdf", "iloveyou", "trustno", "monkey", "dragon",
	"football", "baseball", "soccer", "cricket", "sunshine", "princess",
	"master", "shadow", "superman", "batman", "starwars", "pokemon", "whatever",
	"freedom", "access", "hello", "test", "testing", "demo", "temp", "temporary",
	"system", "server", "network", "internet", "computer", "google", "microsoft",
	"apple", "india", "bharat", "mumbai", "delhi", "summer", "winter", "spring",
	"autumn", "january", "february", "march", "april", "june", "july", "august",
	"september", "october", "november", "december", "monday", "friday",
	"company", "office", "secure", "security", "private", "vpn", "wireguard",
	"tunnex", "tunnel", "zerotrust", "abc", "abcd", "abcdef", "qwertyuiop",
	"love", "lovely", "family", "jesus", "god", "krishna", "ganesh", "om",
	"newyear", "christmas", "happy", "birthday", "mother", "father", "baby",
)

// commonPasswords are refused as a whole. Most are 12 or more characters,
// since anything shorter already fails the minimum length.
var commonPasswords = toSet(
	"123456789012", "1234567890123", "12345678901234", "123456123456",
	"123123123123", "111111111111", "000000000000", "121212121212",
	"112233445566", "123321123321", "147258369147", "159357159357",
	"987654321098", "098765432112", "102030405060", "101010101010",
	"password1234", "password12345", "password123456", "passwordpassword",
	"iloveyou1234", "iloveyouiloveyou", "qwerty123456", "qwertyqwerty",
	"qwertyuiop12", "qwertyuiop123", "1qaz2wsx3edc", "1qaz2wsx3edc4rfv",
	"zaq12wsxcde3", "1q2w3e4r5t6y", "q1w2e3r4t5y6", "a1b2c3d4e5f6",
	"abc123abc123", "abcd1234abcd", "abcdefgh1234", "abc123456789",
	"aaaaaaaaaaaa", "letmein12345", "welcome12345", "welcome123456",
	"changeme1234", "administrator", "administrator1", "admin1234567",
	"adminadmin123", "rootroot1234", "testtest1234", "monkey123456",
	"dragon123456", "football1234", "baseball1234", "sunshine1234",
	"princess1234", "superman1234", "trustno11234", "starwars1234",
	"mypassword123", "mypassword1234", "yourpassword", "newpassword1",
	"newpassword123", "secretpassword", "supersecret1", "supersecret123",
	"correcthorsebatterystaple", "thequickbrownfox", "lovelovelove",
	"123456789abc", "123456789qwe", "1234567890qwe", "1234qwerasdf",
	"qwerasdfzxcv", "1234qwer1234", "asdfasdfasdf", "zxcvbnm12345",
)

func toSet(words ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(words))
	for _, w := range words {
		m[w] = struct{}{}
	}
	return m
}
