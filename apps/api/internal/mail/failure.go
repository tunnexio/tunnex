package mail

import (
	"context"
	"errors"
	"net"
	"net/mail"
	"strconv"
	"strings"

	gomail "github.com/wneessen/go-mail"
)

// SenderAddress is the address mail is sent from (SMOKE-FIX-1 F9): the configured sender, or, when none
// is set, the SMTP username if it is an email address. Most providers only accept their own account as
// the sender, so the username is the default that works.
func SenderAddress(cfg Config) string {
	if from := strings.TrimSpace(cfg.From); from != "" {
		return from
	}
	if user := strings.TrimSpace(cfg.Username); user != "" {
		if parsed, err := mail.ParseAddress(user); err == nil && parsed.Address == user {
			return user
		}
	}
	return ""
}

// reservedMailDomains are suffixes no public mail provider accepts as a sender domain (RFC 2606, RFC 6761,
// and the private .internal/.lan names). Checked at console Save/Test only, never at start-up: a
// development mail catcher legitimately accepts them.
var reservedMailDomains = []string{".local", ".localhost", ".internal", ".invalid", ".test", ".example", ".lan", ".home.arpa", ".localdomain"}

// SenderDomainProblem says why a sender address cannot be used with a real provider, or "" when it can.
func SenderDomainProblem(address string) string {
	at := strings.LastIndex(address, "@")
	if at < 0 {
		return "Enter a sender email address."
	}
	domain := strings.ToLower(strings.TrimSuffix(address[at+1:], "."))
	if strings.HasPrefix(domain, "[") || net.ParseIP(domain) != nil {
		return "Use a sender address on a real domain, not an IP address."
	}
	if domain == "localhost" || !strings.Contains(domain, ".") {
		return "Use a sender address on a real domain your SMTP provider allows, usually the SMTP username."
	}
	for _, suffix := range reservedMailDomains {
		if strings.HasSuffix("."+domain, suffix) {
			return "Use a sender address on a real domain your SMTP provider allows, usually the SMTP username. Addresses ending in .local, .test or .invalid are refused by mail providers."
		}
	}
	return ""
}

// FailureCategory is why an SMTP send failed, as a fixed category (SMOKE-FIX-1 F10).
type FailureCategory string

const (
	FailureConnection FailureCategory = "connection"
	FailureTLS        FailureCategory = "tls"
	FailureAuth       FailureCategory = "authentication"
	FailureSender     FailureCategory = "sender"
	FailureRecipient  FailureCategory = "recipient"
	FailureRefused    FailureCategory = "message"
	FailureTimeout    FailureCategory = "timeout"
	FailureUnknown    FailureCategory = "unknown"
)

// ClassifyFailure turns a send error into a category and the SMTP reply code when the server gave one
// ("550" or "550 5.7.1"). It never returns the server's free text, which can echo account details.
func ClassifyFailure(err error) (FailureCategory, string) {
	if err == nil {
		return "", ""
	}
	code := ""
	var sendErr *gomail.SendError
	if errors.As(err, &sendErr) {
		if c := sendErr.ErrorCode(); c > 0 {
			code = strconv.Itoa(c)
			if enhanced := sendErr.EnhancedStatusCode(); enhanced != "" {
				code += " " + enhanced
			}
		}
		switch sendErr.Reason {
		case gomail.ErrSMTPMailFrom:
			return FailureSender, code
		case gomail.ErrSMTPRcptTo:
			return FailureRecipient, code
		case gomail.ErrSMTPData, gomail.ErrSMTPDataClose:
			return FailureRefused, code
		case gomail.ErrConnCheck:
			return FailureConnection, code
		}
	}
	text := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(text, "i/o timeout") || strings.Contains(text, "deadline exceeded"):
		return FailureTimeout, code
	case strings.Contains(text, "smtp auth") || strings.Contains(text, "authentication"):
		return FailureAuth, code
	case strings.Contains(text, "starttls") || strings.Contains(text, "tls") || strings.Contains(text, "x509") || strings.Contains(text, "certificate"):
		return FailureTLS, code
	case strings.Contains(text, "dial") || strings.Contains(text, "no such host") || strings.Contains(text, "connection refused") || strings.Contains(text, "network is unreachable"):
		return FailureConnection, code
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return FailureConnection, code
	}
	return FailureUnknown, code
}

// FailureMessage is the sentence Settings shows for a failed test: what was refused and what to do.
func FailureMessage(category FailureCategory, code string) string {
	reply := ""
	if code != "" {
		reply = " (reply " + code + ")"
	}
	var msg string
	switch category {
	case FailureConnection:
		msg = "Tunnex could not connect to the SMTP server. Check the host name and port, and that this server can reach it."
	case FailureTimeout:
		msg = "The SMTP server did not answer in time. Check the host name and port, and that this server can reach it."
	case FailureTLS:
		msg = "The secure connection (STARTTLS) to the SMTP server failed. Use the provider's STARTTLS port, usually 587, and check its certificate."
	case FailureAuth:
		msg = "The SMTP server refused the username or password" + reply + ". Check the credentials, or an app password if your provider needs one."
	case FailureSender:
		msg = "The SMTP server refused the sender address" + reply + ". Use an address your provider allows you to send from, usually the SMTP username."
	case FailureRecipient:
		msg = "The SMTP server refused the recipient address" + reply + ". Check the address the test was sent to."
	case FailureRefused:
		msg = "The SMTP server refused the message" + reply + ". Check the sender address and your provider's sending limits."
	default:
		msg = "The SMTP server did not accept the test" + reply + ". Check the host, STARTTLS port, sender and credentials."
	}
	return msg + " Saved settings were not changed."
}
