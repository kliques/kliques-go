package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"unicode/utf16"
)

func Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func Decode(value string, size int) ([]byte, error) {
	if value == "" || containsInvalidBase64URL(value) {
		return nil, errors.New("malformed schema-4 encoding")
	}
	b, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || Encode(b) != value || (size >= 0 && len(b) != size) {
		return nil, errors.New("malformed schema-4 encoding")
	}
	return b, nil
}
func HashBytes(b []byte) string { sum := sha256.Sum256(b); return Encode(sum[:]) }
func HashJSON(value any) (string, error) {
	b, err := CanonicalJSON(value)
	if err != nil {
		return "", err
	}
	return HashBytes(b), nil
}
func containsInvalidBase64URL(s string) bool {
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return true
		}
	}
	return false
}

// CanonicalJSON implements the schema-4 canonical JSON profile used by all first-party SDKs.
func CanonicalJSON(value any) ([]byte, error) {
	var out bytes.Buffer
	if err := writeCanonical(&out, value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
func writeCanonical(out *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
		return nil
	case string:
		return writeJSONString(out, v)
	case bool:
		if v {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
		return nil
	case json.Number:
		text := string(v)
		if !canonicalIntegerSyntax(text) {
			return errors.New("noncanonical schema-4 JSON number")
		}
		parsed, err := strconv.ParseInt(text, 10, 64)
		if err != nil || parsed > maxSafeInteger || parsed < -maxSafeInteger {
			return errors.New("schema-4 JSON integer exceeds safe range")
		}
		out.WriteString(text)
		return nil
	case int:
		return writeSafeInteger(out, int64(v))
	case int64:
		return writeSafeInteger(out, v)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v == 0 && math.Signbit(v) || v > float64(maxSafeInteger) || v < float64(-maxSafeInteger) {
			return errors.New("noncanonical schema-4 JSON number")
		}
		out.WriteString(strconv.FormatInt(int64(v), 10))
		return nil
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeCanonical(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeJSONString(out, key); err != nil {
				return err
			}
			out.WriteByte(':')
			if err := writeCanonical(out, v[key]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
		return nil
	default:
		// Structs and typed slices are normalized through JSON, with UseNumber preserving integers.
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("noncanonical schema-4 JSON value: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var normalized any
		if err = dec.Decode(&normalized); err != nil {
			return err
		}
		if reflectSameType(normalized, value) {
			return errors.New("noncanonical schema-4 JSON value")
		}
		return writeCanonical(out, normalized)
	}
}
func reflectSameType(a, b any) bool { return fmt.Sprintf("%T", a) == fmt.Sprintf("%T", b) }

func writeJSONString(out *bytes.Buffer, value string) error {
	var quoted bytes.Buffer
	encoder := json.NewEncoder(&quoted)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return err
	}
	encoded := bytes.TrimSuffix(quoted.Bytes(), []byte{'\n'})
	encoded = bytes.ReplaceAll(encoded, []byte(`\u2028`), []byte("\u2028"))
	encoded = bytes.ReplaceAll(encoded, []byte(`\u2029`), []byte("\u2029"))
	out.Write(encoded)
	return nil
}

const maxSafeInteger int64 = 9007199254740991

func writeSafeInteger(out *bytes.Buffer, value int64) error {
	if value > maxSafeInteger || value < -maxSafeInteger {
		return errors.New("schema-4 JSON integer exceeds safe range")
	}
	out.WriteString(strconv.FormatInt(value, 10))
	return nil
}

func canonicalIntegerSyntax(value string) bool {
	if value == "0" {
		return true
	}
	if value == "" || value == "-" {
		return false
	}
	if value[0] == '-' {
		value = value[1:]
		if value == "0" {
			return false
		}
	}
	if value == "" || value[0] < '1' || value[0] > '9' {
		return false
	}
	for _, r := range value[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func utf16Less(left, right string) bool {
	a := utf16.Encode([]rune(left))
	b := utf16.Encode([]rune(right))
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

func decodeJSON(data []byte) (any, error) {
	duplicate := json.NewDecoder(bytes.NewReader(data))
	if err := validateJSONTokens(duplicate); err != nil {
		return nil, err
	}
	if token, err := duplicate.Token(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("trailing schema-4 JSON data after %v", token)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if trailing, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("trailing schema-4 JSON data after %v", trailing)
	}
	return v, nil
}

func validateJSONTokens(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("schema-4 JSON object key is not a string")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate schema-4 JSON field %q", key)
			}
			seen[key] = struct{}{}
			if err := validateJSONTokens(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := validateJSONTokens(dec); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected schema-4 JSON delimiter")
	}
	_, err = dec.Token()
	return err
}
