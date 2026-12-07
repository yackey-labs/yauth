package ssosaml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugin"
)

// sloConnectionMatch is one active connection that shares the request's IdP
// entity ID, with its decrypted config.
type sloConnectionMatch struct {
	Conn   *domain.SsoConnection
	Config *SamlConnectionConfig
}

// resolveSLOConnections returns every active SAML connection whose IdP entity
// ID matches the request. The handler verifies the signature against each
// candidate's cert and accepts only the one that actually verifies: an
// attacker who squats the victim's entity ID with their own cert cannot make
// the victim's SLO ambiguous (their cert does not verify the IdP's request),
// and a request they sign themselves is still refused later by the
// connection-org membership check.
func (p *ssoSAMLPlugin) resolveSLOConnections(conns []*domain.SsoConnection, reqIssuer string) ([]sloConnectionMatch, string) {
	issuerKey := IssuerKeyFromEntityID(reqIssuer)
	var matches []sloConnectionMatch
	for _, conn := range conns {
		if conn.Kind != domain.ConnectionKindSamlSP || conn.Status != domain.ConnectionStatusActive {
			continue
		}
		c, err := unmarshalSamlConfig(p.cfg.EncryptionKey, conn.Config)
		if err != nil {
			continue
		}
		if IssuerKeyFromEntityID(c.IdpEntityID) == issuerKey {
			matches = append(matches, sloConnectionMatch{Conn: conn, Config: &c})
		}
	}
	if len(matches) == 0 {
		return nil, "no SAML connection matches the request issuer"
	}
	return matches, ""
}

// logoutRequestXML is the minimal subset of a SAML 2.0 <LogoutRequest> we read.
type logoutRequestXML struct {
	XMLName      xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol LogoutRequest"`
	ID           string   `xml:"ID,attr"`
	IssueInstant string   `xml:"IssueInstant,attr"`
	NotOnOrAfter string   `xml:"NotOnOrAfter,attr"`
	Issuer       string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	NameID       string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`
}

// registerSamlSLO wires {method} {prefix}/sso/saml/slo as a public huma-native
// operation. It receives an IdP-initiated SAML Single Logout request over the
// HTTP-Redirect binding, verifies its signature against the IdP certificate,
// and terminates the matching local sessions server-side — making IdP-side
// offboarding propagate to this SAML SP. GET and POST share this handler but
// register as distinct OperationIDs (huma requires operation-id uniqueness).
//
// The input is `_ *struct{}` so huma never consumes the POST body or rewrites
// r.URL.RawQuery — the handler reads the raw octet source itself (query for GET,
// urlencoded body for POST) so the redirect-binding signed-octet-string
// reconstruction stays byte-exact.
//
// Security: the LogoutRequest signature is REQUIRED and verified against the
// connection's configured IdP cert (SAML Binding §3.4.4.1 redirect-binding
// signature over the raw query). An unsigned or badly-signed request is
// rejected, closing the "anyone can force-logout any NameID" hole. Only the
// HTTP-Redirect binding is accepted. All error/redirect/200 responses are
// emitted via flowOutput so their status/body bytes stay byte-identical.
func (p *ssoSAMLPlugin) registerSamlSLO(host plugin.PluginHost, api huma.API, prefix, method, operationID string) {
	huma.Register(api, huma.Operation{
		OperationID: operationID,
		Method:      method,
		Path:        prefix + "/sso/saml/slo",
		Summary:     "IdP-initiated SAML Single Logout (signed HTTP-Redirect binding)",
		Tags:        []string{"oauth"},
		Security:    []map[string][]string{}, // explicitly public
		Middlewares: flowGuards(api),
	}, func(ctx context.Context, _ *struct{}) (*flowOutput, error) {
		r, w, err := flowReqResp(ctx)
		if err != nil {
			return nil, err
		}
		// Redirect binding carries params in the query (GET) or, for some IdPs,
		// a urlencoded body (POST). Use the raw source so we can reconstruct the
		// exact signed octet string.
		rawSource := r.URL.RawQuery
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			rawSource = string(body)
		}
		raw := parseRawQuery(rawSource)

		samlReq := urlDecode(raw["SAMLRequest"])
		sigAlg := urlDecode(raw["SigAlg"])
		signature := urlDecode(raw["Signature"])
		relayState := urlDecode(raw["RelayState"])
		if samlReq == "" || sigAlg == "" || signature == "" {
			return sloError("missing SAMLRequest/SigAlg/Signature (signed HTTP-Redirect binding required)"), nil
		}

		xmlBytes, err := inflateSAML(samlReq)
		if err != nil {
			return sloError("could not decode SAMLRequest"), nil
		}
		var lr logoutRequestXML
		if err := xml.Unmarshal(xmlBytes, &lr); err != nil || strings.TrimSpace(lr.NameID) == "" {
			return sloError("malformed LogoutRequest"), nil
		}
		// Bound the request's lifetime. Without this a captured signed
		// LogoutRequest is a permanent forced-logout token once the replay
		// cache entry expires (and the cache is process-local, so N pods
		// give N replays per window).
		now := time.Now().UTC()
		const sloMaxAge = 5 * time.Minute
		issuedStr := strings.TrimSpace(lr.IssueInstant)
		if issuedStr == "" {
			return sloError("LogoutRequest missing IssueInstant"), nil
		}
		issued, err := time.Parse(time.RFC3339, issuedStr)
		if err != nil {
			return sloError("LogoutRequest has invalid IssueInstant"), nil
		}
		if issued.After(now.Add(sloMaxAge)) || now.After(issued.Add(sloMaxAge)) {
			return sloError("LogoutRequest is outside its validity window"), nil
		}
		if noa := strings.TrimSpace(lr.NotOnOrAfter); noa != "" {
			exp, err := time.Parse(time.RFC3339, noa)
			if err != nil || now.After(exp.Add(sloMaxAge)) {
				return sloError("LogoutRequest has expired"), nil
			}
		}
		reqIssuer := strings.TrimSpace(lr.Issuer)
		nameID := strings.TrimSpace(lr.NameID)

		// Find the SAML connection whose IdP entity id matches the request.
		conns, err := host.Repo().ListAllSsoConnections(ctx)
		if err != nil {
			return sloError("internal error"), nil
		}
		matches, reason := p.resolveSLOConnections(conns, reqIssuer)
		if reason != "" {
			return sloError(reason), nil
		}

		// Verify the redirect-binding signature against each candidate's IdP
		// cert and accept exactly one. This keeps a squatted entity ID from
		// disabling the real tenant's SLO (its cert still verifies the IdP's
		// request) and from being used to sign one (only the squatter's cert
		// verifies, and the org check below refuses the victim's NameID).
		var chosen *sloConnectionMatch
		for i := range matches {
			cert, cerr := parsePEMCert(matches[i].Config.IdpX509Cert)
			if cerr != nil {
				continue
			}
			if verr := verifyRedirectSignature(rawSource, sigAlg, signature, cert, matches[i].Config.AllowSHA1Signatures); verr == nil {
				if chosen != nil {
					return sloError("multiple SAML connections share this issuer; refusing ambiguous logout"), nil
				}
				chosen = &matches[i]
			}
		}
		if chosen == nil {
			return sloError("LogoutRequest signature invalid"), nil
		}
		cfg := chosen.Config

		// Replay protection on the request ID.
		if lr.ID != "" && p.replay().Seen(cfg.IdpEntityID, lr.ID, time.Now().UTC().Add(p.cfg.ReplayCacheTTL)) {
			// Already processed — idempotent success.
			return &flowOutput{Status: http.StatusOK}, nil
		}

		// Map NameID → local user and terminate every session. An org-scoped
		// connection may only terminate a user who belongs to that org: a
		// squatter's connection must not log out another tenant's user just
		// because they share an entity ID.
		var ext *domain.ExternalIdentity
		var extErr error
		for _, key := range chosen.Conn.ExternalIdentityProviderCandidates() {
			ext, extErr = host.Repo().GetExternalIdentityByProviderAndExternalID(ctx, key, nameID)
			if extErr == nil && ext != nil {
				break
			}
		}
		if extErr == nil && ext != nil {
			if chosen.Conn.OrganizationID != "" {
				m, merr := host.Repo().GetMembershipByOrgUser(ctx, chosen.Conn.OrganizationID, ext.UserID)
				if merr != nil {
					return sloError("internal error"), nil
				}
				if m == nil {
					// Not this connection's user; acknowledge without revoking.
					http.SetCookie(w, auth.SessionCookie(cookieOptionsFromHost(host, r, -1), ""))
					return &flowOutput{Status: http.StatusOK}, nil
				}
			}
			_, _ = host.Repo().DeleteUserSessions(ctx, ext.UserID)
			_, _ = host.Repo().RevokeAllUserRefreshTokens(ctx, ext.UserID)
		}
		// Clear this browser's session cookie too (raw-writer header mutation).
		http.SetCookie(w, auth.SessionCookie(cookieOptionsFromHost(host, r, -1), ""))

		// Reply with a LogoutResponse over the redirect binding when the IdP
		// published an SLO endpoint; otherwise a bare 200.
		if cfg.IdpSloURL != "" {
			if loc, err := p.buildLogoutResponseRedirect(host, cfg, r, lr.ID, relayState); err == nil {
				return &flowOutput{Status: http.StatusFound, Location: loc}, nil
			}
		}
		return &flowOutput{Status: http.StatusOK}, nil
	})
}

// buildLogoutResponseRedirect builds a SAML LogoutResponse and returns the
// HTTP-Redirect binding URL to send the user back to the IdP's SLO endpoint.
func (p *ssoSAMLPlugin) buildLogoutResponseRedirect(host plugin.PluginHost, cfg *SamlConnectionConfig, r *http.Request, requestID, relayState string) (string, error) {
	sp, err := buildServiceProvider(cfg, host.BaseURL(), "")
	if err != nil {
		return "", err
	}
	resp, err := sp.MakeLogoutResponse(cfg.IdpSloURL, requestID)
	if err != nil {
		return "", err
	}
	u := resp.Redirect(relayState)
	if u == nil {
		return "", errors.New("nil redirect")
	}
	return u.String(), nil
}

// --- redirect-binding signature verification --------------------------

// verifyRedirectSignature verifies a SAML HTTP-Redirect binding signature
// (SAML Bindings §3.4.4.1). The signed octet string is the raw, still-encoded
// query parameters in the canonical order SAMLRequest [, RelayState], SigAlg.
//
// allowSHA1 is the connection's AllowSHA1Signatures flag. The rsa-sha1 arm
// below used to be unconditional: an attacker who could produce a SHA-1
// collision against the IdP's signing key could force-terminate any user's
// sessions over an unauthenticated GET. Same policy and same operator-facing
// text as the assertion path (algDenyListVerifier), so an operator who moves
// one connection off SHA-1 does not have to discover the SLO half separately.
func verifyRedirectSignature(rawSource, sigAlg, signatureB64 string, cert *x509.Certificate, allowSHA1 bool) error {
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("idp cert is not RSA")
	}
	sig, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return errors.New("signature not base64")
	}

	raw := parseRawQuery(rawSource)
	var b strings.Builder
	b.WriteString("SAMLRequest=")
	b.WriteString(raw["SAMLRequest"])
	if rs, ok := raw["RelayState"]; ok && rs != "" {
		b.WriteString("&RelayState=")
		b.WriteString(rs)
	}
	b.WriteString("&SigAlg=")
	b.WriteString(raw["SigAlg"])
	signed := []byte(b.String())

	var hash crypto.Hash
	var digest []byte
	switch sigAlg {
	case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":
		hash = crypto.SHA256
		s := sha256.Sum256(signed)
		digest = s[:]
	case "http://www.w3.org/2000/09/xmldsig#rsa-sha1":
		// The arm and its crypto/sha1 import stay: it is still reachable
		// for a connection that has opted in via allow_sha1_signatures.
		if !allowSHA1 {
			return errors.New(sha1Refused)
		}
		hash = crypto.SHA1
		s := sha1.Sum(signed)
		digest = s[:]
	default:
		return errors.New("unsupported SigAlg")
	}
	return rsa.VerifyPKCS1v15(pub, hash, digest, sig)
}

// parseRawQuery splits a raw query/body string into key→raw(still-encoded)value
// without percent-decoding, so signature reconstruction is byte-exact.
func parseRawQuery(rawSource string) map[string]string {
	out := make(map[string]string)
	for _, pair := range strings.Split(rawSource, "&") {
		if pair == "" {
			continue
		}
		if eq := strings.IndexByte(pair, '='); eq >= 0 {
			out[pair[:eq]] = pair[eq+1:]
		} else {
			out[pair] = ""
		}
	}
	return out
}

func urlDecode(s string) string {
	v, err := url.QueryUnescape(s)
	if err != nil {
		return ""
	}
	return v
}

// inflateSAML base64-decodes then raw-DEFLATE-inflates a redirect-binding
// SAMLRequest into its XML bytes.
func inflateSAML(b64 string) ([]byte, error) {
	compressed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	fr := flate.NewReader(bytes.NewReader(compressed))
	defer fr.Close()
	return io.ReadAll(io.LimitReader(fr, 1<<20))
}

// sloError reproduces net/http's http.Error response byte-for-byte as a
// flowOutput: a 400 with text/plain; charset=utf-8, X-Content-Type-Options:
// nosniff, and the message followed by a trailing newline (http.Error appends
// "\n"). Emitting it through flowOutput keeps the SLO error wire contract
// (status/headers/body) identical to the pre-huma handler.
func sloError(msg string) *flowOutput {
	return &flowOutput{
		Status:              http.StatusBadRequest,
		ContentType:         "text/plain; charset=utf-8",
		XContentTypeOptions: "nosniff",
		Body:                []byte(msg + "\n"),
	}
}
