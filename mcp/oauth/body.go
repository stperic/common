package oauth

import (
	"io"
	"net/http"
	"time"
)

// ReadBody bounds unauthenticated protocol and browser-adapter input in both
// bytes and time. Call it before entering an authority transaction. A consumer
// serving this authority over HTTP must preserve ResponseController support
// through its response-writer wrappers.
func ReadBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(10 * time.Second))
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		// Do not clear an expired deadline while unread bytes remain. HTTP/1
		// may otherwise drain the incomplete body before writing the refusal.
		r.Close = true
		w.Header().Set("Connection", "close")
		return nil, err
	}
	_ = controller.SetReadDeadline(time.Time{})
	return data, nil
}
