// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package awsauth

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The sdkcompat module checks the signatures.

func testConfig() Config {
	return Config{Region: "us-east-1", Credentials: NewCache(StaticProvider{AccessKeyID: "AKID", SecretAccessKey: "secret"})}
}

func TestNewRoundTripperValidates(t *testing.T) {
	noRegion, noCreds := testConfig(), testConfig()
	noRegion.Region, noCreds.Credentials = "", nil
	if _, err := NewRoundTripper(noRegion, "es", nil); !errors.Is(err, ErrNoRegion) {
		t.Errorf("without a region: %v, want ErrNoRegion", err)
	}
	if _, err := NewRoundTripper(noCreds, "es", nil); err == nil {
		t.Error("succeeded without credentials")
	}
	for _, service := range []string{"", "s3"} {
		if _, err := NewRoundTripper(testConfig(), service, nil); err == nil {
			t.Errorf("succeeded with service %q", service)
		}
	}
}

func TestRoundTripper(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/") {
			t.Errorf("Authorization %q", r.Header.Get("Authorization"))
		}
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte(r.RequestURI + " " + string(body)))
	}))
	defer srv.Close()
	rt, err := NewRoundTripper(testConfig(), "es", nil)
	if err != nil {
		t.Fatal(err)
	}
	// A body of unknown length would be sent chunked, unsigned.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"//a/../b%2Fc/?z=1&a=x+y", io.MultiReader(strings.NewReader("payload")))
	before := req.URL.String()
	resp, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got, _ := io.ReadAll(resp.Body); string(got) != "/b%2Fc/?a=x%20y&z=1 payload" {
		t.Errorf("server received %q", got)
	}
	if req.URL.String() != before || len(req.Header) != 0 {
		t.Errorf("RoundTrip modified the request: %s %v", req.URL, req.Header)
	}
}

type failingBody struct{ closed bool }

func (b *failingBody) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (b *failingBody) Close() error             { b.closed = true; return nil }

func TestRoundTripperErrors(t *testing.T) {
	next := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("request was sent")
		return nil, errors.New("sent")
	})
	rt, err := NewRoundTripper(testConfig(), "es", next)
	if err != nil {
		t.Fatal(err)
	}
	body := &failingBody{}
	req, _ := http.NewRequest(http.MethodPost, "http://example.com/", body)
	if _, err := rt.RoundTrip(req); err == nil || !body.closed {
		t.Errorf("unreadable body: error %v, closed %v", err, body.closed)
	}

	cfg := testConfig()
	cfg.Credentials = NewCache(StaticProvider{})
	if rt, err = NewRoundTripper(cfg, "es", next); err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if _, err := rt.RoundTrip(req); err == nil {
		t.Error("succeeded without credentials")
	}
}
