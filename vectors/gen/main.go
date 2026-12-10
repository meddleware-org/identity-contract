//go:build ignore

// Generator of vectors/jws.json: the shared signature-layer vectors that the Go verifier and the Rust crate must both pass, so an algorithm-confusion
// or key-handling fix in one cannot be missed in the other (FU-0190). Run it only to change the vectors on purpose:
//
//	go run vectors/gen/main.go > vectors/jws.json
//
// The keys are generated fresh on every run, so the committed file is the record: the tests read it, they never run this program. Nothing signed here
// is trusted by any production system.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
)

// enc is unpadded base64url, the encoding of every JOSE value.
func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// must stops the generator on an error: there is nothing to recover to.
func must[T any](v T, err error) T {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return v
}

// jwk is a public key as the vectors publish it (private members are added only for the one vector that must be refused for carrying one).
type jwk map[string]string

// vector is one case: a token, the key set it is checked against, the allowed algorithms, and the shared verdict.
type vector struct {
	Name       string   `json:"name"`
	Why        string   `json:"why"`
	Token      string   `json:"token"`
	Algorithms []string `json:"algorithms"`
	Verdict    string   `json:"verdict"`
	// Code is the shared refusal vocabulary: malformed, algorithm, key or signature (empty for ok).
	Code string `json:"code,omitempty"`
}

// signer is a key pair with the JWK that publishes its public half and a function that signs for its algorithm.
type signer struct {
	alg  string
	pub  jwk
	sign func([]byte) []byte
}

// token builds a compact JWS from a header, the claims and a signature function over the signing input.
func token(header map[string]any, claims map[string]any, sign func([]byte) []byte) string {
	h := enc(must(json.Marshal(header)))
	p := enc(must(json.Marshal(claims)))
	in := h + "." + p
	return in + "." + enc(sign([]byte(in)))
}

func main() {
	// RS256, 2048 bits (the smallest the contract accepts).
	rk := must(rsa.GenerateKey(rand.Reader, 2048))
	rs := signer{alg: "RS256", pub: jwk{"kty": "RSA", "kid": "rs-1", "use": "sig", "n": enc(rk.N.Bytes()), "e": enc(big.NewInt(int64(rk.E)).Bytes())}, sign: func(in []byte) []byte {
		h := sha256.Sum256(in)
		return must(rsa.SignPKCS1v15(nil, rk, crypto.SHA256, h[:]))
	}}
	// A 1024-bit RSA key: below the contract's floor, so a key set holding it yields no usable key.
	wk := must(rsa.GenerateKey(rand.Reader, 1024))
	weak := signer{alg: "RS256", pub: jwk{"kty": "RSA", "kid": "rs-weak", "n": enc(wk.N.Bytes()), "e": enc(big.NewInt(int64(wk.E)).Bytes())}, sign: func(in []byte) []byte {
		h := sha256.Sum256(in)
		return must(rsa.SignPKCS1v15(nil, wk, crypto.SHA256, h[:]))
	}}
	// ES256 on P-256, the signature the raw 64 bytes r || s.
	ek := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	ecPub := func(kid string) jwk {
		return jwk{"kty": "EC", "kid": kid, "crv": "P-256", "x": enc(ek.PublicKey.X.FillBytes(make([]byte, 32))), "y": enc(ek.PublicKey.Y.FillBytes(make([]byte, 32)))}
	}
	ecSign := func(in []byte) []byte {
		h := sha256.Sum256(in)
		r, s := must2(ecdsa.Sign(rand.Reader, ek, h[:]))
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	es := signer{alg: "ES256", pub: ecPub("es-1"), sign: ecSign}
	// Ed25519.
	epub, epriv := must2(ed25519.GenerateKey(rand.Reader))
	ed := signer{alg: "EdDSA", pub: jwk{"kty": "OKP", "kid": "ed-1", "crv": "Ed25519", "x": enc(epub)}, sign: func(in []byte) []byte { return ed25519.Sign(epriv, in) }}

	// The extra keys of the set: an EC key stated for another algorithm, an RSA key meant for encryption, and an EC key that carries its private member.
	esAlg := ecPub("es-alg-rs")
	esAlg["alg"] = "RS256"
	rsEnc := jwk{"kty": "RSA", "kid": "rs-enc", "use": "enc", "n": rs.pub["n"], "e": rs.pub["e"]}
	esPriv := ecPub("es-private")
	esPriv["d"] = enc(ek.D.FillBytes(make([]byte, 32)))
	keys := []jwk{rs.pub, es.pub, ed.pub, weak.pub, esAlg, rsEnc, esPriv}

	claims := map[string]any{"iss": "https://idp.example", "sub": "user-1", "aud": "https://api.example", "iat": 1700000000, "exp": 4102444800}
	all := []string{"RS256", "ES256", "EdDSA"}
	hdr := func(alg, kid string) map[string]any { return map[string]any{"alg": alg, "typ": "at+jwt", "kid": kid} }
	good := func(s signer, kid string) string { return token(hdr(s.alg, kid), claims, s.sign) }

	// A valid RS256 token to take apart in the tampering cases.
	validRS := good(rs, "rs-1")
	parts := func(t string) [3]string {
		var out [3]string
		i, j := indexDot(t)
		out[0], out[1], out[2] = t[:i], t[i+1:j], t[j+1:]
		return out
	}
	vp := parts(validRS)
	otherClaims := enc(must(json.Marshal(map[string]any{"iss": "https://idp.example", "sub": "admin", "aud": "https://api.example", "exp": 4102444800})))

	// The key bytes an attacker would use as an HMAC secret in an algorithm-confusion forgery: the public key as published.
	der := must(x509.MarshalPKIXPublicKey(&rk.PublicKey))
	mac := func(in []byte) []byte { m := hmac.New(sha256.New, der); m.Write(in); return m.Sum(nil) }

	v := []vector{
		{"rs256-valid", "an RS256 token signed by the published RSA key", good(rs, "rs-1"), all, "ok", ""},
		{"es256-valid", "an ES256 token signed by the published P-256 key", good(es, "es-1"), all, "ok", ""},
		{"eddsa-valid", "an EdDSA token signed by the published Ed25519 key", good(ed, "ed-1"), all, "ok", ""},
		{"payload-tampered", "the signature of one payload on another payload", vp[0] + "." + otherClaims + "." + vp[2], all, "reject", "signature"},
		{"signature-truncated", "the last byte of the signature removed (cut at a base64url boundary, so every decoder reads it as a one-byte-shorter signature)", validRS[:len(validRS)-2], all, "reject", "signature"},
		{"alg-none", "alg none with an empty signature", token(hdr("none", "rs-1"), claims, func([]byte) []byte { return nil }), all, "reject", "algorithm"},
		{"alg-hs256-confusion", "HS256 with the RSA public key as the HMAC secret (the classic confusion forgery)", token(hdr("HS256", "rs-1"), claims, mac), all, "reject", "algorithm"},
		{"alg-not-allowed", "a valid ES256 token when the caller allows only RS256", good(es, "es-1"), []string{"RS256"}, "reject", "algorithm"},
		{"kid-unknown", "a valid-looking token naming a key that is not in the set", token(hdr("RS256", "no-such-key"), claims, rs.sign), all, "reject", "key"},
		{"kid-wrong-type", "an RS256 header naming the EC key", token(hdr("RS256", "es-1"), claims, rs.sign), all, "reject", "key"},
		{"key-stated-for-another-alg", "an ES256 token whose key says it is for RS256", token(hdr("ES256", "es-alg-rs"), claims, ecSign), all, "reject", "algorithm"},
		{"key-for-encryption", "a correctly signed RS256 token under a key marked use=enc", token(hdr("RS256", "rs-enc"), claims, rs.sign), all, "reject", "key"},
		{"key-with-private-member", "a correctly signed ES256 token under a key that carries its private member d", token(hdr("ES256", "es-private"), claims, ecSign), all, "reject", "key"},
		{"key-too-weak", "a correctly signed RS256 token under a 1024-bit RSA key", token(hdr("RS256", "rs-weak"), claims, weak.sign), all, "reject", "key"},
		{"es256-signature-der", "an ES256 signature in DER form instead of raw r || s", derES(hdr("ES256", "es-1"), claims, ek), all, "reject", "signature"},
		{"four-parts", "a fourth dot-separated part", validRS + ".x", all, "reject", "malformed"},
		{"two-parts", "no signature part", vp[0] + "." + vp[1], all, "reject", "malformed"},
		{"header-not-base64", "a header that is not base64url", "!!!." + vp[1] + "." + vp[2], all, "reject", "malformed"},
		{"header-not-object", "a header that is a JSON array", enc([]byte("[]")) + "." + vp[1] + "." + vp[2], all, "reject", "malformed"},
		{"payload-not-object", "a payload that is a JSON array", signRaw(hdr("RS256", "rs-1"), "[]", rs.sign), all, "reject", "malformed"},
		{"empty", "an empty string", "", all, "reject", "malformed"},
	}
	doc := map[string]any{
		"version":     1,
		"description": "Shared signature-layer vectors for the Go verifier and the Rust crate. A case passes when the verdict (ok or reject) and, for a reject, the code match.",
		"keys":        keys,
		"vectors":     v,
	}
	out := must(json.MarshalIndent(doc, "", "  "))
	fmt.Println(string(out))
}

// must2 is must for a call with two results.
func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return a, b
}

// indexDot returns the positions of the two dots of a compact JWS.
func indexDot(t string) (int, int) {
	first := -1
	for i := 0; i < len(t); i++ {
		if t[i] == '.' {
			if first < 0 {
				first = i
			} else {
				return first, i
			}
		}
	}
	return -1, -1
}

// derES signs with ES256 but encodes the signature as ASN.1 DER, which the contract refuses.
func derES(header, claims map[string]any, k *ecdsa.PrivateKey) string {
	return token(header, claims, func(in []byte) []byte {
		h := sha256.Sum256(in)
		return must(ecdsa.SignASN1(rand.Reader, k, h[:]))
	})
}

// signRaw signs a header and a raw payload text (not necessarily an object).
func signRaw(header map[string]any, payload string, sign func([]byte) []byte) string {
	in := enc(must(json.Marshal(header))) + "." + enc([]byte(payload))
	return in + "." + enc(sign([]byte(in)))
}
