package main

// Deliberately insecure fixture for verify/tests/run.sh. Nothing here is real.
var tr = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}

func handler(w http.ResponseWriter, r *http.Request) {
	q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", r.FormValue("name"))
	bio := template.HTML(r.FormValue("bio"))
	_, _ = q, bio
}
