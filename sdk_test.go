package sdk

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	cryptoRand "crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func BenchmarkVerify_ES256(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.ES256, func() (crypto.Signer, error) {
		return ecdsa.GenerateKey(elliptic.P256(), cryptoRand.Reader)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_ES384(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.ES384, func() (crypto.Signer, error) {
		return ecdsa.GenerateKey(elliptic.P384(), cryptoRand.Reader)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_ES512(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.ES512, func() (crypto.Signer, error) {
		return ecdsa.GenerateKey(elliptic.P521(), cryptoRand.Reader)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_RS256_2048(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.RS256, func() (crypto.Signer, error) {
		return rsa.GenerateKey(cryptoRand.Reader, 2048)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_RS256_3084(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.RS256, func() (crypto.Signer, error) {
		return rsa.GenerateKey(cryptoRand.Reader, 3084)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_RS256_4096(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.RS256, func() (crypto.Signer, error) {
		return rsa.GenerateKey(cryptoRand.Reader, 4096)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_RS384_2048(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.RS384, func() (crypto.Signer, error) {
		return rsa.GenerateKey(cryptoRand.Reader, 2048)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_RS384_3084(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.RS384, func() (crypto.Signer, error) {
		return rsa.GenerateKey(cryptoRand.Reader, 3084)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_RS384_4096(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.RS384, func() (crypto.Signer, error) {
		return rsa.GenerateKey(cryptoRand.Reader, 4096)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_RS512_2048(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.RS512, func() (crypto.Signer, error) {
		return rsa.GenerateKey(cryptoRand.Reader, 2048)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_RS512_3084(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.RS512, func() (crypto.Signer, error) {
		return rsa.GenerateKey(cryptoRand.Reader, 3084)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_RS512_4096(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.RS512, func() (crypto.Signer, error) {
		return rsa.GenerateKey(cryptoRand.Reader, 4096)
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_MLDSA44(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.MLDSA44, func() (crypto.Signer, error) {
		return mldsa.GenerateKey(mldsa.MLDSA44())
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_MLDSA65(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.MLDSA65, func() (crypto.Signer, error) {
		return mldsa.GenerateKey(mldsa.MLDSA65())
	})
	benchmarkVerify(b, privateKey, signer)
}

func BenchmarkVerify_MLDSA87(b *testing.B) {
	privateKey, signer := generateSigner(b, jose.MLDSA87, func() (crypto.Signer, error) {
		return mldsa.GenerateKey(mldsa.MLDSA87())
	})
	benchmarkVerify(b, privateKey, signer)
}

func benchmarkVerify(b *testing.B, privateKey crypto.Signer, signer jose.Signer) {
	b.Helper()
	bs, err := json.Marshal(&Identity{
		Name:   "Test User",
		User:   "test-username",
		Email:  "test@pomerium.com",
		Groups: []string{"dev", "admin"},
	})
	require.NoError(b, err)
	jws, err := signer.Sign(bs)
	require.NoError(b, err)
	serialized, err := jws.CompactSerialize()
	require.NoError(b, err)
	for b.Loop() {
		sig, err := jose.ParseSignedCompact(serialized, allowedSignatureAlgorithms)
		require.NoError(b, err)
		_, err = sig.Verify(privateKey.Public())
		require.NoError(b, err)
	}
}

func TestVerifier_GetIdentity(t *testing.T) {
	var jwks jose.JSONWebKeySet
	// good keyset
	pKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptoRand.Reader)
	assert.NoError(t, err)
	jwkPriv := jose.JSONWebKey{Key: pKey, Use: "sig", Algorithm: string(jose.ES256)}
	thumbprint, err := jwkPriv.Thumbprint(crypto.SHA256)
	assert.NoError(t, err)
	jwkPriv.KeyID = base64.URLEncoding.EncodeToString(thumbprint)
	jwkPub := jose.JSONWebKey{Key: pKey.Public(), KeyID: jwkPriv.KeyID, Use: "sig", Algorithm: string(jose.ES256)}
	jwks.Keys = append(jwks.Keys, jwkPub)
	goodSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jwkPriv}, nil)
	assert.NoError(t, err)
	// bad signer
	badKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptoRand.Reader)
	assert.NoError(t, err)
	badJWK := jose.JSONWebKey{Key: badKey, Use: "sig", Algorithm: string(jose.ES256)}
	badJWK.KeyID = jwkPriv.KeyID
	badSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: badJWK}, nil)
	assert.NoError(t, err)

	fn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, err := FromContext(r.Context())
		if err != nil {
			fmt.Fprintf(w, `{"error":"%s"}`, err)
			return
		}
		fmt.Fprint(w, a.Email)
	})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b, err := json.Marshal(jwks)
		assert.NoError(t, err)
		fmt.Fprint(w, string(b))
	}))
	defer ts.Close()

	start := time.Now()
	iat := jwt.NewNumericDate(start)
	fiveMinutesAgo := jwt.NewNumericDate(start.Add(-5 * time.Minute))
	fiveMinutesFromNow := jwt.NewNumericDate(start.Add(5 * time.Minute))

	tests := []struct {
		name        string
		jwkEndpoint string
		datastore   JSONWebKeyStore
		logger      *slog.Logger
		httpClient  *http.Client
		expected    *jwt.Expected
		headerKey   string
		signer      jose.Signer
		identity    *Identity
		headerValue string
		wantNewErr  bool
		want        string
	}{
		{"custom datastore", ts.URL, newMockCache(10), nil, nil, nil, defaultAttestationHeader, goodSigner, &Identity{Email: "user@pomerium.com"}, "", false, "user@pomerium.com"},
		{"bad JWKS url", "http://user:abc{DEf1=ghi@example.com", nil, nil, nil, nil, defaultAttestationHeader, nil, nil, "", true, ""},
		{"can't parse empty JWT", ts.URL, nil, nil, nil, nil, defaultAttestationHeader, nil, nil, "", false, `{"error":"attestation token not found"}`},
		{"can't parse malformed JWT", ts.URL, nil, nil, nil, nil, defaultAttestationHeader, nil, nil, "malformed", false, `{"error":"failed to parse Pomerium JWT assertion: go-jose/go-jose: compact JWS format must have three parts"}`},
		{"bad signing key", ts.URL, nil, nil, nil, nil, defaultAttestationHeader, badSigner, &Identity{Email: "user@pomerium.com"}, "", false, `{"error":"invalid Pomerium JWT assertion signature: go-jose/go-jose: error in cryptographic primitive"}`},
		{"good", ts.URL, nil, nil, nil, nil, defaultAttestationHeader, goodSigner, &Identity{Email: "user@pomerium.com", Claims: jwt.Claims{IssuedAt: iat, Expiry: fiveMinutesFromNow}}, "", false, "user@pomerium.com"},
		{"does not pass iss validation", ts.URL, nil, nil, nil, &jwt.Expected{Issuer: "pomerium"}, defaultAttestationHeader, goodSigner, &Identity{Email: "user@pomerium.com"}, "", false, "{\"error\":\"unexpected Pomerium JWT assertion claim: go-jose/go-jose/jwt: validation failed, invalid issuer claim (iss)\"}"},
		{"does pass iss validation", ts.URL, nil, nil, nil, &jwt.Expected{Issuer: ts.URL}, defaultAttestationHeader, goodSigner, &Identity{Email: "user@pomerium.com", Claims: jwt.Claims{Issuer: ts.URL}}, "", false, "user@pomerium.com"},
		{"good enforces sub validation", ts.URL, nil, nil, nil, &jwt.Expected{Subject: "1234"}, defaultAttestationHeader, goodSigner, &Identity{Email: "user@pomerium.com", Claims: jwt.Claims{Subject: "1234"}}, "", false, "user@pomerium.com"},
		{"expired", ts.URL, nil, nil, nil, nil, defaultAttestationHeader, goodSigner, &Identity{Email: "user@pomerium.com", Claims: jwt.Claims{IssuedAt: fiveMinutesAgo, Expiry: fiveMinutesAgo}}, "", false, `{"error":"unexpected Pomerium JWT assertion claim: go-jose/go-jose/jwt: validation failed, token is expired (exp)"}`},
		{"issued in the future", ts.URL, nil, nil, nil, nil, defaultAttestationHeader, goodSigner, &Identity{Email: "user@pomerium.com", Claims: jwt.Claims{IssuedAt: fiveMinutesFromNow, Expiry: fiveMinutesFromNow}}, "", false, `{"error":"unexpected Pomerium JWT assertion claim: go-jose/go-jose/jwt: validation failed, token issued in the future (iat)"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := New(&Options{
				JWKSEndpoint: tt.jwkEndpoint,
				Datastore:    tt.datastore,
				Logger:       tt.logger,
				HTTPClient:   tt.httpClient,
				Expected:     tt.expected,
			})

			if (err != nil) != tt.wantNewErr {
				t.Errorf("Verifier.New() error = %v, wantNewErr %v", err, tt.wantNewErr)
				return
			} else if err != nil {
				// expected error
				return
			}

			r := httptest.NewRequest(http.MethodGet, "/test", nil)
			if tt.signer != nil {
				b, err := json.Marshal(tt.identity)
				assert.NoError(t, err)
				obj, err := tt.signer.Sign(b)
				assert.NoError(t, err)
				serialized, err := obj.CompactSerialize()
				assert.NoError(t, err)
				r.Header.Set(tt.headerKey, serialized)
			} else if tt.headerValue != "" {
				r.Header.Set(tt.headerKey, tt.headerValue)
			}

			w := httptest.NewRecorder()
			srv := AddIdentityToRequest(v)(fn)
			srv.ServeHTTP(w, r)
			resp := w.Result()
			body, err := io.ReadAll(resp.Body)
			assert.NoError(t, err)

			assert.Equalf(t, tt.want, string(body), "expected body")
		})
	}
}

func TestVerifier_JWKFetcherFunc(t *testing.T) {
	t.Parallel()
	pKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptoRand.Reader)
	require.NoError(t, err)
	jwkPriv := jose.JSONWebKey{Key: pKey, Use: "sig", Algorithm: string(jose.ES256)}
	thumbprint, err := jwkPriv.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	jwkPriv.KeyID = base64.URLEncoding.EncodeToString(thumbprint)
	jwkPub := jose.JSONWebKey{Key: pKey.Public(), KeyID: jwkPriv.KeyID, Use: "sig", Algorithm: string(jose.ES256)}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jwkPriv}, nil)
	require.NoError(t, err)

	b, err := json.Marshal(&Identity{Email: "user@pomerium.com"})
	require.NoError(t, err)
	obj, err := signer.Sign(b)
	require.NoError(t, err)
	serialized, err := obj.CompactSerialize()
	require.NoError(t, err)

	t.Run("good", func(t *testing.T) {
		t.Parallel()
		v, err := New(&Options{
			JWKFetcherFunc: func(_ context.Context, _ *jwt.JSONWebToken, _ string) (*jose.JSONWebKey, error) {
				return &jwkPub, nil
			},
		})
		require.NoError(t, err)
		_, err = v.GetIdentity(t.Context(), serialized)
		assert.NoError(t, err)
	})
	t.Run("bad", func(t *testing.T) {
		t.Parallel()
		e := errors.New("TEST ERROR")
		v, err := New(&Options{
			JWKFetcherFunc: func(_ context.Context, _ *jwt.JSONWebToken, _ string) (*jose.JSONWebKey, error) {
				return nil, e
			},
		})
		require.NoError(t, err)
		_, err = v.GetIdentity(t.Context(), serialized)
		assert.ErrorIs(t, err, e)
	})
}

var _ JSONWebKeyStore = &mockCache{}

type mockCache struct {
	capacity int
	data     map[string]*jose.JSONWebKey
	keyIDs   []string
}

func newMockCache(capacity int) *mockCache {
	return &mockCache{
		capacity: capacity,
		data:     make(map[string]*jose.JSONWebKey),
		keyIDs:   make([]string, capacity),
	}
}

func (c *mockCache) Get(keyID string) (*jose.JSONWebKey, bool) {
	val, ok := c.data[keyID]
	return val, ok
}

func (c *mockCache) Add(keyID string, value *jose.JSONWebKey) {
	slot := len(c.data)
	if len(c.data) == c.capacity {
		slot = rand.Intn(c.capacity)
		delete(c.data, c.keyIDs[slot])
	}
	c.keyIDs[slot] = keyID
	c.data[keyID] = value
}

func generateSigner(tb testing.TB, alg jose.SignatureAlgorithm, generatePrivateKey func() (crypto.Signer, error)) (privateKey crypto.Signer, signer jose.Signer) {
	var err error
	privateKey, err = generatePrivateKey()
	require.NoError(tb, err)
	jwkPriv := jose.JSONWebKey{Key: privateKey, Use: "sig", Algorithm: string(alg)}
	thumbprint, err := jwkPriv.Thumbprint(crypto.SHA256)
	assert.NoError(tb, err)
	jwkPriv.KeyID = base64.URLEncoding.EncodeToString(thumbprint)
	signer, err = jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jwkPriv}, nil)
	require.NoError(tb, err)
	return privateKey, signer
}
