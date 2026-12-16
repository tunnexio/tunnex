package proxy

import (
	"bytes"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/tunnexio/tunnex/packages/apptransport"
)

// Use the same page for unavailable hosts and denied authority. Never include
// private origin configuration, credentials or upstream errors in a response.
// The wording tells a member what to do next without saying why they were
// refused: a missing grant, an unpublished app and an unknown host look alike.
func deny(w http.ResponseWriter) {
	denyPage(w, false)
}

func (h *Handler) deny(w http.ResponseWriter) {
	link := ""
	if h.myApps.Load() == nil && h.Console != nil {
		h.rememberConsole(h.Console) // static configuration; no authority call
	}
	if p := h.myApps.Load(); p != nil && !h.beam {
		link = *p
	}
	if h.beam && h.Console != nil {
		// LS-UX-1: static configuration, identical for every refusal.
		link = (&url.URL{Scheme: h.Console.Scheme, Host: h.Console.Host, Path: "/beam/shared-with-me"}).String()
	}
	denyPageWithLink(w, h.beam, link)
}

func denyPage(w http.ResponseWriter, beam bool) {
	denyPageWithLink(w, beam, "")
}

func denyPageWithLink(w http.ResponseWriter, beam bool, myApps string) {
	brand := "TUNNEX APP ACCESS"
	title, heading := "Can&#39;t open this application", "You can&#39;t open this application"
	// One page for every cause, outages included, so the copy fits both.
	message := "Reopen it from My Applications. If it still won&#39;t open, ask your administrator."
	if beam {
		brand = "TUNNEX LOCAL SHARING"
		title, heading = "Shared app unavailable", "This shared app isn&#39;t available"
		message = "The share may have ended or been paused, or your account may not have access. Open Shared with me in Tunnex Local Sharing, or ask the person who shared the link."
	}
	writePage(w, http.StatusForbidden, brand, title, heading, message, consoleLink(myApps, beam))
}

// pageHeaders are the headers every proxy-rendered page carries: no caching, no framing, no scripts and no
// external assets.
func pageHeaders(h http.Header) {
	h.Set("Origin-Agent-Cluster", "?1")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
}

func writePage(w http.ResponseWriter, status int, brand, title, heading, message, link string) {
	pageHeaders(w.Header())
	w.WriteHeader(status)
	_, _ = w.Write(renderPage(brand, title, heading, message, link))
}

// renderPage is the one branded page layout. title, heading and message are TRUSTED (already escaped by
// the caller); link is pre-rendered by consoleLink.
func renderPage(brand, title, heading, message, link string) []byte {
	return []byte(fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>%s · Tunnex</title>
<style>body{margin:0;background:#0d0f12;color:#f4f5f7;font:16px/1.6 system-ui,sans-serif}main{box-sizing:border-box;max-width:38rem;margin:12vh auto;padding:2rem}.brand{color:#a5acb8;font-size:.8rem;letter-spacing:.12em}h1{font-size:2rem;line-height:1.2;margin:1.2rem 0}p{color:#b9bec8}a{display:inline-block;margin-top:1rem;margin-right:.5rem;padding:.65rem 1rem;border:1px solid #565d69;border-radius:.5rem;color:#f4f5f7;text-decoration:none}a:focus-visible{outline:3px solid #94bcff;outline-offset:4px}</style></head>
<body><main><div class="brand">%s</div><h1>%s</h1><p>%s</p>%s<a href="/">Try again</a></main></body></html>`, title, brand, heading, message, link))
}

// unavailablePage is served only AFTER a request was authorized (SMOKE-FIX-1 F15): the person may open
// this application and the gateway could not reach it. It names the application by its address, says
// what happened in plain words and offers Try again and the way back. It never carries the origin's
// address or the upstream error.
func (h *Handler) unavailablePage(host string) []byte {
	brand, back := "TUNNEX APP ACCESS", ""
	if h.myApps.Load() == nil && h.Console != nil {
		h.rememberConsole(h.Console) // static configuration, as on the deny page
	}
	if p := h.myApps.Load(); p != nil && !h.beam {
		back = *p
	}
	if h.beam {
		brand = "TUNNEX LOCAL SHARING"
		if h.Console != nil {
			back = (&url.URL{Scheme: h.Console.Scheme, Host: h.Console.Host, Path: "/beam/shared-with-me"}).String()
		}
	}
	message := "The application at " + html.EscapeString(host) + " isn&#39;t responding right now. Try again in a moment. If it keeps happening, tell your administrator."
	if h.beam {
		message = "The shared app at " + html.EscapeString(host) + " isn&#39;t responding right now. The person sharing it may have stopped their app. Try again in a moment."
	}
	return renderPage(brand, "Application not responding", "This application isn&#39;t responding", message, backLink(back, h.beam))
}

func (h *Handler) unavailable(w http.ResponseWriter, host string) {
	pageHeaders(w.Header())
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write(h.unavailablePage(host))
}

func backLink(link string, beam bool) string {
	if link == "" {
		return ""
	}
	label := "Back to My Applications"
	if beam {
		label = "Back to Local Sharing"
	}
	return `<a href="` + html.EscapeString(link) + `">` + label + `</a>`
}

// consoleLink is identical for every refusal on every host (no enumeration) and escaped for HTML.
func consoleLink(link string, beam bool) string {
	if link == "" {
		return ""
	}
	label := "Open My Applications"
	if beam {
		label = "Open Local Sharing"
	}
	return `<p><a href="` + html.EscapeString(link) + `">` + label + `</a></p>`
}

// connectorErrorPage recognises a response the gateway connector produced itself: marked with
// ProxyErrorHeader, or, from a connector older than SMOKE-FIX-1, a bare 502 "Application unavailable".
func (h *Handler) connectorErrorPage(response *http.Response, host string) ([]byte, int, bool) {
	switch response.Header.Get(apptransport.ProxyErrorHeader) {
	case apptransport.ProxyErrorOriginUnreachable:
		return h.unavailablePage(host), http.StatusBadGateway, true
	case apptransport.ProxyErrorRefused:
		return renderDenyPage(h), http.StatusForbidden, true
	}
	if response.StatusCode != http.StatusBadGateway || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/plain") || response.ContentLength > int64(len(apptransport.LegacyUnavailableBody)) {
		return nil, 0, false
	}
	head := make([]byte, len(apptransport.LegacyUnavailableBody)+1)
	n, _ := io.ReadFull(response.Body, head)
	if string(head[:n]) == apptransport.LegacyUnavailableBody {
		_ = response.Body.Close()
		return h.unavailablePage(host), http.StatusBadGateway, true
	}
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head[:n]), response.Body), response.Body}
	return nil, 0, false
}

func renderDenyPage(h *Handler) []byte {
	rec := &pageRecorder{header: http.Header{}}
	h.deny(rec)
	return rec.body.Bytes()
}

type pageRecorder struct {
	header http.Header
	body   bytes.Buffer
}

func (r *pageRecorder) Header() http.Header         { return r.header }
func (r *pageRecorder) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *pageRecorder) WriteHeader(int)             {}

func replaceResponse(response *http.Response, status int, page []byte) {
	if response.Body != nil {
		_ = response.Body.Close()
	}
	response.StatusCode = status
	response.Status = fmt.Sprintf("%d %s", status, http.StatusText(status))
	response.Header = http.Header{}
	pageHeaders(response.Header)
	response.Body = io.NopCloser(bytes.NewReader(page))
	response.ContentLength = int64(len(page))
	response.Header.Set("Content-Length", strconv.Itoa(len(page)))
}
