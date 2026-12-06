// Command lockout-example is a runnable demonstration of the lockout
// plugin paired with email-password.
//
// It opens an in-memory repository, builds a YAuth
// instance with the email-password and lockout plugins, and serves it
// under /api/auth/* on :3002. The lockout plugin's LoggingMailer prints
// any unlock-token link to stderr; copy and paste the token from there
// to drive the unlock flow.
//
// Try it:
//
//	go run ./examples/lockout
//
//	# register, then trip the lockout with bad passwords:
//	curl -i -X POST http://localhost:3002/api/auth/register \
//	  -H 'Content-Type: application/json' \
//	  -d '{"email":"alice@example.com","password":"correct horse battery staple"}'
//
//	for i in 1 2 3 4 5; do
//	  curl -i -X POST http://localhost:3002/api/auth/login \
//	    -H 'Content-Type: application/json' \
//	    -d '{"email":"alice@example.com","password":"WRONG"}'
//	done
//
//	# the account is now locked; even the correct password gets the same
//	# 401 "invalid email or password" an unknown address gets:
//	curl -i -X POST http://localhost:3002/api/auth/login \
//	  -H 'Content-Type: application/json' \
//	  -d '{"email":"alice@example.com","password":"correct horse battery staple"}'
//
//	# request an unlock email; copy the token from stderr:
//	curl -i -X POST http://localhost:3002/api/auth/account/request-unlock \
//	  -H 'Content-Type: application/json' \
//	  -d '{"email":"alice@example.com"}'
//
//	curl -i -X POST http://localhost:3002/api/auth/account/unlock \
//	  -H 'Content-Type: application/json' \
//	  -d '{"token":"<paste-here>"}'
package main

import (
	"log"
	"net/http"
	"time"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/plugins/lockout"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

func main() {
	repo := memrepo.New()

	ya, err := yauth.New(repo, yauth.NewDefaultConfig()).
		WithPlugin(emailpassword.New(emailpassword.Config{})).
		WithPlugin(lockout.New(lockout.Config{
			MaxAttempts: 5,
			LockoutDurations: []time.Duration{
				30 * time.Second,
				2 * time.Minute,
				10 * time.Minute,
				1 * time.Hour,
			},
			LinkBaseURL: "http://localhost:3002/api/auth/unlock",
		})).
		Build()
	if err != nil {
		log.Fatalf("build yauth: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))

	addr := ":3002"
	log.Printf("yauth-go lockout example listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("listen: %v", err)
	}
}
