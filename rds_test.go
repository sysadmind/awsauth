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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// isolate keeps the developer's own AWS setup out of a test.
func isolate(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SESSION_TOKEN",
		"AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
		"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_USE_FIPS_ENDPOINT"} {
		t.Setenv(k, "")
	}
	t.Setenv("AWS_CONFIG_FILE", empty)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", empty)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

func TestTokenSource(t *testing.T) {
	isolate(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_REGION", "eu-west-1")

	tok, err := NewTokenSource(Options{}).Token(context.Background(), "db.example.com:5432", "exporter")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("https://" + tok)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != "db.example.com:5432" || q.Get("Action") != "connect" || q.Get("DBUser") != "exporter" ||
		!strings.HasPrefix(q.Get("X-Amz-Credential"), "AKIDEXAMPLE/") || !strings.Contains(q.Get("X-Amz-Credential"), "/eu-west-1/rds-db/") {
		t.Errorf("token %s", tok)
	}
	if _, err := NewTokenSource(Options{}).Token(context.Background(), "db.example.com", "exporter"); err == nil {
		t.Error("Token without a port succeeded")
	}
}

func TestTokenSourceAssumesRole(t *testing.T) {
	isolate(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDBASE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("RoleArn") != "arn:aws:iam::1:role/exporter" || !strings.Contains(r.Header.Get("Authorization"), "Credential=AKIDBASE/") {
			t.Errorf("AssumeRole request %v, Authorization %q", r.Form, r.Header.Get("Authorization"))
		}
		for k, want := range map[string]string{"ExternalId": "ext", "RoleSessionName": "session", "Tags.member.1.Key": "team", "Tags.member.1.Value": "db"} {
			if got := r.Form.Get(k); got != want {
				t.Errorf("AssumeRole %s = %q, want %q", k, got, want)
			}
		}
		fmt.Fprintf(w, "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAROLE</AccessKeyId>"+
			"<SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>%s</Expiration>"+
			"</Credentials></AssumeRoleResult></AssumeRoleResponse>", time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	}))
	defer srv.Close()
	t.Setenv("AWS_ENDPOINT_URL_STS", srv.URL)

	s := NewTokenSource(Options{
		Region: "us-east-1", RoleARN: "arn:aws:iam::1:role/exporter",
		Role: AssumeRoleOptions{ExternalID: "ext", RoleSessionName: "session", Tags: map[string]string{"team": "db"}},
	})
	for range 3 {
		tok, err := s.Token(context.Background(), "db:5432", "u")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(tok, "X-Amz-Credential=ASIAROLE%2F") || !strings.Contains(tok, "X-Amz-Security-Token=t&") {
			t.Errorf("token not signed with the role's credentials: %s", tok)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("STS called %d times, want 1: credentials should be cached", n)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTokenSourceFIPS(t *testing.T) {
	defer func(c *http.Client) { stsClient = c }(stsClient)
	for _, tc := range []struct{ env, profile, want string }{
		{"", "", "sts.us-east-1.amazonaws.com"},
		{"true", "", "sts-fips.us-east-1.amazonaws.com"},
		{"", "true", "sts-fips.us-east-1.amazonaws.com"},
		{"false", "true", "sts.us-east-1.amazonaws.com"},
	} {
		isolate(t)
		t.Setenv("AWS_ACCESS_KEY_ID", "AKID")
		t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
		t.Setenv("AWS_USE_FIPS_ENDPOINT", tc.env)
		f := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(f, []byte("[default]\nregion = us-east-1\nuse_fips_endpoint = "+tc.profile+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("AWS_CONFIG_FILE", f)
		var got string
		stsClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			got = r.URL.Host
			return nil, errors.New("no network in tests")
		})}
		_, _ = NewTokenSource(Options{RoleARN: "arn:aws:iam::1:role/r"}).Token(context.Background(), "db:5432", "u")
		if got != tc.want {
			t.Errorf("env %q, profile %q: called %q, want %q", tc.env, tc.profile, got, tc.want)
		}
	}
}

func TestTokenSourceRetriesAfterFailure(t *testing.T) {
	isolate(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKID")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	s := NewTokenSource(Options{})
	if _, err := s.Token(context.Background(), "db:5432", "u"); !errors.Is(err, ErrNoRegion) {
		t.Fatalf("Token without a region = %v, want ErrNoRegion", err)
	}
	t.Setenv("AWS_REGION", "us-east-1")
	if _, err := s.Token(context.Background(), "db:5432", "u"); err != nil {
		t.Errorf("Token after fixing the configuration = %v", err)
	}
}

func TestTokenSourceWaitStopsWithContext(t *testing.T) {
	s := NewTokenSource(Options{})
	s.sem <- struct{}{} // another caller is loading
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := s.Token(ctx, "db:5432", "u"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Token while another caller loads = %v, want deadline exceeded", err)
	}
}
