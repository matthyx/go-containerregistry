// Copyright 2018 Google LLC All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transport

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

type downgradeTestTransport func(*http.Request) (*http.Response, error)

func (f downgradeTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPingRejectsHTTPSDowngrade(t *testing.T) {
	reg, err := name.NewRegistry("registry.example.test")
	if err != nil {
		t.Fatal(err)
	}

	httpRequests := 0

	tr := downgradeTestTransport(func(req *http.Request) (*http.Response, error) {
		resp := &http.Response{
			Request: req,
			Header:  make(http.Header),
			Body:    io.NopCloser(strings.NewReader("")),
		}

		if req.URL.Scheme == "https" {
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "http://registry.example.test/v2/")
		} else {
			httpRequests++
			resp.StatusCode = http.StatusUnauthorized
			resp.Header.Set("WWW-Authenticate", "Basic")
		}

		return resp, nil
	})

	challenge, err := Ping(context.Background(), reg, tr)

	t.Logf("Plain HTTP requests: %d", httpRequests)
	t.Logf("Challenge: %+v", challenge)
	t.Logf("Error: %v", err)

	if err == nil {
		t.Error("expected HTTPS-to-HTTP downgrade to be rejected")
	}

	if httpRequests != 0 {
		t.Errorf("expected zero HTTP requests, got %d", httpRequests)
	}
}

func TestTransportRejectsHTTPSDowngradeWithCredentials(t *testing.T) {
	reg := mustRegistry("registry.example.test")

	httpRequests := 0
	credentialRequests := 0

	tr := downgradeTestTransport(func(req *http.Request) (*http.Response, error) {
		resp := &http.Response{
			Request: req,
			Header:  make(http.Header),
			Body:    io.NopCloser(strings.NewReader("")),
		}

		if req.URL.Scheme == "https" {
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "http://registry.example.test/v2/")
		} else {
			httpRequests++
			if req.Header.Get("Authorization") != "" {
				credentialRequests++
			}
			resp.StatusCode = http.StatusUnauthorized
			resp.Header.Set("WWW-Authenticate", "Basic")
		}

		return resp, nil
	})

	auth := &authn.Basic{
		Username: "test-user",
		Password: "test-password",
	}

	tp, err := NewWithContext(context.Background(), reg, auth, tr, nil)

	if err == nil {
		req, reqErr := http.NewRequest(http.MethodGet,
			"https://registry.example.test/v2/test/manifests/latest", nil)
		if reqErr != nil {
			t.Fatal(reqErr)
		}

		resp, requestErr := tp.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		t.Logf("Manifest request error: %v", requestErr)
	}

	t.Logf("Plain HTTP requests: %d", httpRequests)
	t.Logf("Plain HTTP credential requests: %d", credentialRequests)

	if err == nil {
		t.Error("expected transport initialization to reject downgrade")
	}
	if httpRequests != 0 || credentialRequests != 0 {
		t.Error("unexpected plaintext registry communication")
	}
}

func TestExplicitInsecureRegistryStillSupported(t *testing.T) {
	reg := mustInsecureRegistry("registry.example.test")

	tr := downgradeTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme == "https" {
			return nil, io.EOF
		}

		resp := &http.Response{
			Request:    req,
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
		}

		return resp, nil
	})

	challenge, err := Ping(context.Background(), reg, tr)

	if err != nil {
		t.Fatal(err)
	}

	if challenge == nil || !challenge.Insecure {
		t.Fatal("explicitly insecure registry must retain HTTP support")
	}

	t.Log("Explicit insecure registry HTTP support preserved")
}
