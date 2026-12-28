package core

import (
	"net/http"
	"strconv"
	"time"
)

// ProblemType is the content type of session's own error answers (RFC 9457, decision 0063).
const ProblemType = "application/problem+json"

// RetryAfter is the Retry-After of a 503 of session's own, in seconds: what failed (the store, the policy, a key, the issuer)
// is usually back within moments, and a client that retries at once adds to the trouble.
var RetryAfter = strconv.Itoa(int((5 * time.Second).Seconds()))

// Problem is the body of an error answer: type about:blank, the status and its phrase as the title, and session's own
// members (error, a short machine word, and login_url where there is one).
func Problem(status int, members map[string]string) []byte {
	body := map[string]any{"type": "about:blank", "title": http.StatusText(status), "status": status}
	for k, v := range members {
		body[k] = v
	}
	return jsonBody(body)
}
