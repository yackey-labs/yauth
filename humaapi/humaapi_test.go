package humaapi

import (
	"net/http"
	"testing"
)

// TestNewWithCookie pins the published security scheme to the cookie the
// deployment actually issues. The spec used to hardcode "yauth_session" even
// when session.cookie_name (including a __Host- prefix) renamed it.
func TestNewWithCookie(t *testing.T) {
	api := NewWithCookie(http.NewServeMux(), "__Host-yauth")
	ss := api.OpenAPI().Components.SecuritySchemes["sessionCookie"]
	if ss == nil || ss.Name != "__Host-yauth" {
		t.Fatalf("sessionCookie scheme = %+v, want name %q", ss, "__Host-yauth")
	}
	if got := New(http.NewServeMux()).OpenAPI().Components.SecuritySchemes["sessionCookie"].Name; got != "yauth_session" {
		t.Fatalf("default cookie name = %q, want yauth_session", got)
	}
}
