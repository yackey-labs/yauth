package yauthcfg

import (
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// envPrefix is prepended to every config-override environment variable.
const envPrefix = "YAUTH"

var durationType = reflect.TypeOf(time.Duration(0))

// applyEnvOverrides overlays YAUTH_* environment variables onto cfg, so env
// wins over the config file. The variable name for a field is envPrefix plus
// the uppercased YAML path joined by "_": e.g. server.addr → YAUTH_SERVER_ADDR,
// session.ttl → YAUTH_SESSION_TTL, plugins.bearer.enabled →
// YAUTH_PLUGINS_BEARER_ENABLED.
//
// Only scalar fields (string, bool, int kinds, time.Duration, []string) and the
// structs containing them are bound; maps (e.g. oauth.providers) are not
// env-overridable and must be set in the file. A present-but-unparseable value
// is a hard error so a typo'd override fails loudly rather than being ignored.
func applyEnvOverrides(c *Config) error {
	known := make(map[string]struct{})
	if err := bindEnv(reflect.ValueOf(c).Elem(), envPrefix, known); err != nil {
		return err
	}
	// Refuse unknown YAUTH_* names instead of silently ignoring them. A
	// typo such as YAUTH_SERVER_READ_TIMEOUT (no such field) used to be
	// accepted and do nothing, which is a fail-silent widening on the
	// surface operators actually use in containers.
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, envPrefix+"_") {
			continue
		}
		if _, ok := known[name]; !ok {
			return fmt.Errorf("%s: unknown config override (no matching config field)", name)
		}
	}
	return nil
}

func bindEnv(v reflect.Value, prefix string, known map[string]struct{}) error {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name := yamlFieldName(f)
		if name == "-" {
			continue
		}
		envName := prefix + "_" + strings.ToUpper(name)
		fv := v.Field(i)

		// Recurse into nested config structs (but not time.Duration, which is a
		// struct-free named int64, nor pointers — handled as scalars below).
		if fv.Kind() == reflect.Struct && fv.Type() != durationType {
			if err := bindEnv(fv, envName, known); err != nil {
				return err
			}
			continue
		}

		known[envName] = struct{}{}
		raw, ok := os.LookupEnv(envName)
		if !ok {
			continue
		}
		if err := setScalar(fv, raw); err != nil {
			return fmt.Errorf("%s: %w", envName, err)
		}
	}
	return nil
}

// setScalar parses raw into dst according to its kind. Pointer fields are
// allocated as needed so a tri-state *bool can be set from env.
func setScalar(dst reflect.Value, raw string) error {
	if dst.Kind() == reflect.Pointer {
		if dst.IsNil() {
			dst.Set(reflect.New(dst.Type().Elem()))
		}
		return setScalar(dst.Elem(), raw)
	}

	if dst.Type() == durationType {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("invalid duration %q", raw)
		}
		dst.SetInt(int64(d))
		return nil
	}

	switch dst.Kind() {
	case reflect.String:
		dst.SetString(raw)
	case reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("invalid bool %q", raw)
		}
		dst.SetBool(b)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid integer %q", raw)
		}
		// setScalar used to hand a 64-bit value to a narrower field, which
		// truncated mod 2^32 (2147483648 became -2147483648) while the YAML
		// decoder refused the same document.
		if dst.OverflowInt(n) {
			return fmt.Errorf("integer %q out of range for %s", raw, dst.Type())
		}
		dst.SetInt(n)
	case reflect.Slice:
		if dst.Type().Elem().Kind() != reflect.String {
			return fmt.Errorf("unsupported slice type for env override")
		}
		parts := strings.Split(raw, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		dst.Set(reflect.ValueOf(parts))
	default:
		return fmt.Errorf("field type %s is not env-overridable", dst.Kind())
	}
	return nil
}

// yamlFieldName extracts the YAML key for a struct field (the name before any
// comma options), falling back to the Go field name.
func yamlFieldName(f reflect.StructField) string {
	tag := f.Tag.Get("yaml")
	if tag == "" {
		return f.Name
	}
	name := strings.SplitN(tag, ",", 2)[0]
	if name == "" {
		return f.Name
	}
	return name
}
