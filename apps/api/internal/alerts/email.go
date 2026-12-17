package alerts

import (
	"github.com/tunnexio/tunnex/apps/api/internal/mail"
)

// alertEmail renders one alert mail from the same view every chat channel uses (ALERT-UX-2 D1).
func alertEmail(recipient string, payload []byte, server, console string) mail.Message {
	view := buildAlertView(payload, server, console)
	in := view.AlertEmail
	in.To = recipient
	return mail.AlertMessage(in)
}
