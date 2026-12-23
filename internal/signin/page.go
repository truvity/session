package signin

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"

	"github.com/truvity/session/core"
)

// pageData is what the sign-in page is given: the issuers in the site file's order, each with its label and the address of its
// sign-in. A site's own template, when sites may give one, gets the same (decision 0034).
type pageData struct {
	Issuers []pageIssuer
}

type pageIssuer struct {
	Label string
	URL   string // /_session/login?issuer=<id>&return_to=<path>
}

// pageCSP lets the page show itself and its own inline style, and nothing else: no script, no frame, no form, no other origin.
const pageCSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// pageStyle is the one look of session's own pages: the sign-in and the sign-out page.
const pageStyle = `<style>
body { font-family: system-ui, sans-serif; margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; background: #f6f6f6; color: #1a1a1a; }
main { background: #fff; border: 1px solid #ddd; border-radius: 8px; padding: 2rem; width: min(22rem, calc(100vw - 2rem)); box-sizing: border-box; }
h1 { font-size: 1.25rem; margin: 0 0 1.25rem; }
ul { list-style: none; margin: 0; padding: 0; }
li + li { margin-top: 0.75rem; }
a, button { display: block; padding: 0.75rem 1rem; border: 1px solid #888; border-radius: 6px; color: inherit; text-decoration: none; text-align: center; }
button { width: 100%; font: inherit; background: transparent; cursor: pointer; }
a:hover, a:focus, button:hover, button:focus { background: #eee; }
@media (prefers-color-scheme: dark) {
  body { background: #161616; color: #eee; }
  main { background: #222; border-color: #444; }
  a, button { border-color: #777; }
  a:hover, a:focus, button:hover, button:focus { background: #333; }
}
</style>`

// signOutScript is the script of the sign-out page: on the button, the logout of S6 with its CSRF header, and then the
// address the answer names. The page's CSP allows this script by its hash and no other. The request asks for the referrer
// policy same-origin, so that the browser sends the site's Origin although the page's own policy is no-referrer.
const signOutScript = `
(function () {
  var button = document.getElementById('sign-out');
  var status = document.getElementById('status');
  button.addEventListener('click', function () {
    button.disabled = true;
    status.textContent = 'Signing out\u2026';
    fetch('` + core.PathLogout + `', {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', referrerPolicy: 'same-origin',
      headers: { '` + core.CSRFHeader + `': '` + core.CSRFValue + `', 'Accept': 'application/json' }
    }).then(function (r) {
      if (!r.ok) { throw new Error(); }
      return r.json();
    }).then(function (answer) {
      location.assign(answer.logout_url);
    }).catch(function () {
      button.disabled = false;
      status.textContent = 'You are not signed out. Try again.';
    });
  });
  // A page brought back by the browser's back button starts again.
  window.addEventListener('pageshow', function () {
    button.disabled = false;
    status.textContent = '';
  });
})();
`

// signOutCSP is pageCSP with the one script, by its hash, and its one request, to the site itself.
var signOutCSP = func() string {
	d := sha256.Sum256([]byte(signOutScript))
	return "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(d[:]) + "'; connect-src 'self'; " +
		"style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}()

// signOutPage is the sign-out page: the same bytes for every visitor, signed in or not. It is not a template, so that the
// script is served as hashed.
const signOutPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign out</title>
` + pageStyle + `
</head>
<body>
<main>
<h1>Sign out</h1>
<button type="button" id="sign-out">Sign out of this site</button>
<p id="status" role="status"></p>
<noscript><p>Signing out needs JavaScript.</p></noscript>
</main>
<script>` + signOutScript + `</script>
</body>
</html>
`

// signInPage is session's own sign-in page: small, neutral, plain links, no script. html/template escapes each label and
// address.
var signInPage = template.Must(template.New("signin").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in</title>
` + pageStyle + `
</head>
<body>
<main>
<h1>Sign in</h1>
<ul>
{{- range .Issuers}}
<li><a href="{{.URL}}">Sign in with {{.Label}}</a></li>
{{- end}}
</ul>
</main>
</body>
</html>
`))
