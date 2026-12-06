package plugin

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/yackey-labs/yauth/events"
)

func TestEmitFailClosed_HandlerErrorWithoutARefusalBecomesUndecided(t *testing.T) {
	for name, dec := range map[string]events.Decision{
		"continue":    events.Continue(),
		"require mfa": events.RequireMfa("user-1", "pending-1"),
	} {
		t.Run(name, func(t *testing.T) {
			h := &emitOnlyHost{on: events.EventLoginAttempt, dec: dec, err: errors.New("replica unreachable")}
			got := EmitFailClosed(context.Background(), h, events.AuthEvent{Type: events.EventLoginAttempt})
			if got != events.Undecided() {
				t.Fatalf("got %+v, want events.Undecided()", got)
			}
		})
	}
}

// A handler that refuses AND errors has already chosen its answer. Turning
// its 401 into a 500 would let an anonymous caller tell the accounts it
// errors on apart from the rest.
func TestEmitFailClosed_HandlerErrorKeepsTheHandlersOwnRefusal(t *testing.T) {
	refusal := events.Block(http.StatusUnauthorized, "invalid email or password")
	h := &emitOnlyHost{on: events.EventLoginAttempt, dec: refusal, err: errors.New("lock table unreadable")}
	got := EmitFailClosed(context.Background(), h, events.AuthEvent{Type: events.EventLoginAttempt})
	if got != refusal {
		t.Fatalf("got %+v, want the handler's own refusal %+v", got, refusal)
	}
}

func TestEmitFailClosed_NoErrorPassesTheDecisionThrough(t *testing.T) {
	want := events.RequireMfa("user-1", "pending-1")
	h := &emitOnlyHost{on: events.EventLoginSucceeded, dec: want}
	if got := EmitFailClosed(context.Background(), h, events.AuthEvent{Type: events.EventLoginSucceeded}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
