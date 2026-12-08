package scim

import "testing"

// TestMatchesString_RFCTypeAndCaseSemantics pins two RFC 7644 §3.4.2.2 rules:
// a cross-type comparison is false (a string attribute is not the boolean
// keyword true or the number 1), and eq is Unicode case-fold-equal, not
// strings.EqualFold/ToLower (Σ vs ς).
func TestMatchesString_RFCTypeAndCaseSemantics(t *testing.T) {
	boolVal := FilterValue{Kind: FilterValueBool, Bool: true}
	if boolVal.MatchesString(FilterOpEq, "true") {
		t.Fatal(`active eq "true" over-matched: boolean RHS compared against a string attribute`)
	}
	numVal := FilterValue{Kind: FilterValueNumber, Num: 1}
	if numVal.MatchesString(FilterOpEq, "1") {
		t.Fatal(`userName eq 1 over-matched: number RHS compared against a string attribute`)
	}
	strVal := FilterValue{Kind: FilterValueString, Str: "Σ"}
	if !strVal.MatchesString(FilterOpEq, "ς") {
		t.Fatal("eq is not Unicode case-fold-equal: Σ did not match ς")
	}
}

func TestValidateFilterAttrs_UnknownAttributeIsRefused(t *testing.T) {
	f, errBody := ParseFilter(`nickName eq "alice"`)
	if errBody != nil {
		t.Fatalf("parse: %+v", errBody)
	}
	if errBody := validateFilterAttrs(f, userFilterAttrs); errBody == nil {
		t.Fatal("unknown attribute silently accepted (would match zero rows)")
	}
	known, errBody := ParseFilter(`userName eq "alice@example.com"`)
	if errBody != nil {
		t.Fatalf("parse: %+v", errBody)
	}
	if errBody := validateFilterAttrs(known, userFilterAttrs); errBody != nil {
		t.Fatalf("known attribute refused: %+v", errBody)
	}
}
