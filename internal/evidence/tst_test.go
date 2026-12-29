package evidence

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/sigill-ai/agent-plugins/internal/evidence/evidencetest"
)

// sealWith wraps a token in a JWS the way the platform returns a timestamped seal.
func sealWith(sig string, token []byte) json.RawMessage {
	comp, _ := json.Marshal(map[string]any{"sigTst": map[string]any{"tstTokens": []any{map[string]any{"val": base64.StdEncoding.EncodeToString(token)}}}})
	raw, _ := json.Marshal(map[string]any{"signatures": []any{map[string]any{
		"protected": base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"PS256"}`)), "signature": sig,
		"header": map[string]any{"etsiU": []string{base64.RawURLEncoding.EncodeToString(comp)}},
	}}})
	return raw
}

const sig = "c2lnbmF0dXJlLXZhbHVl"

func TestTimestamp_RealPlatformTokenPasses(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/real-run-end-signature.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSignatureTimestamp(raw); err != nil {
		t.Fatalf("a real Sigill seal timestamp must pass: %v", err)
	}
}

func TestTimestamp_WellFormedBoundTokenPasses(t *testing.T) {
	if err := CheckSignatureTimestamp(sealWith(sig, evidencetest.ForSignature(sig))); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(sig))
	if err := CheckSignatureTimestamp(sealWith(sig, evidencetest.Token(evidencetest.OIDSHA256, s[:]))); err != nil {
		t.Fatal(err)
	}
}

func TestTimestamp_DigestOnlyValFails(t *testing.T) {
	s := sha512.Sum512([]byte(sig))
	if CheckSignatureTimestamp(sealWith(sig, s[:])) == nil {
		t.Fatal("a bare digest is not a timestamp token")
	}
}

func TestTimestamp_ImprintBytesOutsideMessageImprintFail(t *testing.T) {
	s := sha512.Sum512([]byte(sig))
	other := sha512.Sum512([]byte("another signature"))
	tok := append(evidencetest.Token(evidencetest.OIDSHA512, other[:]), s[:]...) // right bytes, wrong place
	if CheckSignatureTimestamp(sealWith(sig, tok)) == nil {
		t.Fatal("the expected bytes appended after the token must not pass")
	}
	if CheckSignatureTimestamp(sealWith(sig, evidencetest.Token(evidencetest.OIDSHA512, other[:]))) == nil {
		t.Fatal("a token over another signature must not pass")
	}
}

func TestTimestamp_WrongAlgorithmFails(t *testing.T) {
	s := sha512.Sum512([]byte(sig))
	// SHA-512 bytes declared as SHA-256: wrong length for the algorithm.
	if CheckSignatureTimestamp(sealWith(sig, evidencetest.Token(evidencetest.OIDSHA256, s[:]))) == nil {
		t.Fatal("an imprint must match its declared algorithm")
	}
	s256 := sha256.Sum256([]byte(sig))
	if CheckSignatureTimestamp(sealWith(sig, evidencetest.Token(evidencetest.OIDSHA512, append(s256[:], s256[:]...)))) == nil {
		t.Fatal("a 64-byte imprint that is not the SHA-512 must fail")
	}
}

func TestTimestamp_IndefiniteLengthBERPasses(t *testing.T) {
	der := evidencetest.ForSignature(sig)
	// Re-encode the outer ContentInfo SEQUENCE with an indefinite length.
	tl, _, err := readTLV(der, 0)
	if err != nil {
		t.Fatal(err)
	}
	ber := append(append([]byte{0x30, 0x80}, tl.content...), 0, 0)
	if err := CheckSignatureTimestamp(sealWith(sig, ber)); err != nil {
		t.Fatalf("BER indefinite length must be accepted: %v", err)
	}
}

// R3-5: a token is a CMS SignedData with a SignerInfo and a DER TSTInfo carrying every mandatory field.
func TestTimestamp_TruncatedStructuresFail(t *testing.T) {
	s := sha512.Sum512([]byte(sig))
	for name, opts := range map[string]evidencetest.Options{
		"no signerInfos":     {NoSignerInfos: true},
		"no serialNumber":    {OmitSerial: true},
		"no genTime":         {OmitGenTime: true},
		"BER inside TSTInfo": {BERTSTInfo: true},
	} {
		if err := CheckSignatureTimestamp(sealWith(sig, evidencetest.TokenWith(evidencetest.OIDSHA512, s[:], opts))); err == nil {
			t.Errorf("%s: must fail", name)
		}
	}
	if err := CheckSignatureTimestamp(sealWith(sig, evidencetest.TokenWith(evidencetest.OIDSHA512, s[:], evidencetest.Options{}))); err != nil {
		t.Fatalf("the complete token must pass: %v", err)
	}
}

// R4-3 (Codex round 4 repro, ported): a GeneralizedTime tag with invalid characters is not a genTime.
func TestTimestamp_InvalidGeneralizedTimeFails(t *testing.T) {
	token := evidencetest.ForSignature(sig)
	bad := bytes.Replace(token, []byte("20261011000000Z"), []byte("XXXXXXXXXXXXXXZ"), 1)
	if bytes.Equal(token, bad) {
		t.Fatal("fixture mutation did not occur")
	}
	if err := CheckSignatureTimestamp(sealWith(sig, bad)); err == nil {
		t.Fatal("invalid mandatory genTime accepted")
	}
}

// R4-3: the TSTInfo's mandatory values are decoded and checked, not only its tags.
func TestTimestamp_InvalidTSTInfoValuesFail(t *testing.T) {
	s := sha512.Sum512([]byte(sig))
	for name, opts := range map[string]evidencetest.Options{
		"version 2":                      {Version: 2},
		"version 3":                      {Version: 3},
		"empty serialNumber":             {SerialContent: []byte{}},
		"non-minimal serialNumber":       {SerialContent: []byte{0x00, 0x01}},
		"non-minimal negative serial":    {SerialContent: []byte{0xff, 0x80}},
		"genTime with an offset":         {GenTime: "20261011000000+0100"},
		"genTime without a zone":         {GenTime: "20261011000000"},
		"genTime local, no Z":            {GenTime: "202610110000000"},
		"genTime month 13":               {GenTime: "20261311000000Z"},
		"genTime trailing fraction zero": {GenTime: "20261011000000.50Z"},
		"genTime lone fraction dot":      {GenTime: "20261011000000.Z"},
		"genTime short":                  {GenTime: "202610110000Z"},
	} {
		if err := CheckSignatureTimestamp(sealWith(sig, evidencetest.TokenWith(evidencetest.OIDSHA512, s[:], opts))); err == nil {
			t.Errorf("%s: must fail", name)
		}
	}
	for name, opts := range map[string]evidencetest.Options{
		"fractional genTime": {GenTime: "20261011000000.123Z"},
		"multi-octet serial": {SerialContent: []byte{0x00, 0x80}},
	} {
		if err := CheckSignatureTimestamp(sealWith(sig, evidencetest.TokenWith(evidencetest.OIDSHA512, s[:], opts))); err != nil {
			t.Errorf("%s: must pass: %v", name, err)
		}
	}
}

// A policy may have an arc of any size, such as 2.25.<UUID>; one that is cut off or not minimal is refused.
func TestTimestamp_PolicyOfAnySize(t *testing.T) {
	token := evidencetest.ForSignature(sig)
	for name, c := range map[string]struct {
		oid string
		ok  bool
	}{
		"128-bit arc": {"\x69\x83\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f", true},
		"32-bit arc":  {"\x2a\x8f\xff\xff\xff\x7f", true},
		"cut off":     {"\x2a\x83", false},
		"not minimal": {"\x2a\x80\x03", false},
		"empty":       {"", false},
	} {
		got := CheckSignatureTimestamp(sealWith(sig, withPolicy(t, token, []byte(c.oid))))
		if (got == nil) != c.ok {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// withPolicy puts another policy (content octets) in the token's TSTInfo and corrects the lengths around it.
func withPolicy(t *testing.T, token, oid []byte) []byte {
	t.Helper()
	old := []byte{0x06, 0x02, 0x2a, 0x03} // 1.2.3, evidencetest's policy
	if bytes.Count(token, old) != 1 {
		t.Fatal("the fixture's policy was not found once")
	}
	var walk func(b []byte) []byte
	walk = func(b []byte) []byte {
		var out []byte
		for len(b) > 0 {
			v, rest, err := readTLV(b, 0)
			if err != nil {
				t.Fatal(err)
			}
			whole, content := b[:len(b)-len(rest)], v.content
			if bytes.Equal(whole, old) {
				content = oid
			} else if bytes.Contains(whole, old) {
				content = walk(content) // containers, and the OCTET STRING around the TSTInfo
			}
			out = append(out, whole[0])
			if n := len(content); n < 0x80 {
				out = append(out, byte(n))
			} else {
				out = append(out, 0x82, byte(n>>8), byte(n))
				if n < 0x100 {
					out = append(out[:len(out)-3], 0x81, byte(n))
				}
			}
			out = append(out, content...)
			b = rest
		}
		return out
	}
	return walk(token)
}
