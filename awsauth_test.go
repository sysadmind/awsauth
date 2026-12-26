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
	"strings"
	"testing"
	"time"
)

func TestSTSEndpoint(t *testing.T) {
	isolate(t)
	for _, tc := range []struct {
		region string
		fips   bool
		want   string
	}{
		{"us-east-1", false, "https://sts.us-east-1.amazonaws.com/"},
		{"us-east-1", true, "https://sts-fips.us-east-1.amazonaws.com/"},
		{"us-gov-west-1", false, "https://sts.us-gov-west-1.amazonaws.com/"},
		{"us-gov-west-1", true, "https://sts.us-gov-west-1.amazonaws.com/"},
		{"cn-north-1", false, "https://sts.cn-north-1.amazonaws.com.cn/"},
		{"eusc-de-east-1", false, "https://sts.eusc-de-east-1.amazonaws.eu/"},
		{"us-iso-east-1", false, "https://sts.us-iso-east-1.c2s.ic.gov/"},
		{"us-isob-east-1", false, "https://sts.us-isob-east-1.sc2s.sgov.gov/"},
		{"eu-isoe-west-1", false, "https://sts.eu-isoe-west-1.cloud.adc-e.uk/"},
		{"us-isof-south-1", false, "https://sts.us-isof-south-1.csp.hci.ic.gov/"},
	} {
		s, err := newSTS(tc.region, tc.fips)
		if err != nil || s.endpoint != tc.want {
			t.Errorf("newSTS(%q, %v) = %q, %v, want %q", tc.region, tc.fips, s.endpoint, err, tc.want)
		}
	}
	if _, err := newSTS("", false); err == nil {
		t.Error("newSTS without a region succeeded")
	}
	t.Setenv("AWS_ENDPOINT_URL", "https://vpce.example/")
	if s, _ := newSTS("us-east-1", false); s.endpoint != "https://sts.us-east-1.amazonaws.com/" {
		t.Errorf("AWS_ENDPOINT_URL: endpoint %q, want it ignored", s.endpoint)
	}
	t.Setenv("AWS_ENDPOINT_URL_STS", "https://sts.vpce.example/")
	if s, _ := newSTS("us-east-1", false); s.endpoint != "https://sts.vpce.example/" {
		t.Errorf("AWS_ENDPOINT_URL_STS: endpoint %q", s.endpoint)
	}
	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true")
	if s, _ := newSTS("us-east-1", false); s.endpoint != "https://sts.us-east-1.amazonaws.com/" {
		t.Errorf("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS: endpoint %q", s.endpoint)
	}
}

func TestParseSTS(t *testing.T) {
	ok := `<AssumeRoleResponse><AssumeRoleResult><Credentials>
  <AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>a&amp;b&lt;c</SecretAccessKey>
  <SessionToken>tok+/=</SessionToken><Expiration>2026-12-19T14:04:05Z</Expiration>
</Credentials></AssumeRoleResult></AssumeRoleResponse>`
	c, err := parseSTS("AssumeRole", "200 OK", 200, []byte(ok))
	want := Credentials{"ASIA1", "a&b<c", "tok+/=", time.Date(2026, 12, 19, 14, 4, 5, 0, time.UTC)}
	if err != nil || c != want {
		t.Errorf("parseSTS = %+v, %v, want %+v", c, err, want)
	}
	_, err = parseSTS("AssumeRole", "403 Forbidden", 403,
		[]byte(`<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not &quot;allowed&quot;</Message></Error></ErrorResponse>`))
	if err == nil || !strings.Contains(err.Error(), `AccessDenied: not "allowed"`) {
		t.Errorf("parseSTS error = %v", err)
	}
	if _, err := parseSTS("AssumeRole", "200 OK", 200, []byte(`<x/>`)); err == nil {
		t.Error("parseSTS without credentials succeeded")
	}
}

func TestCache(t *testing.T) {
	calls := 0
	expires := time.Now().Add(time.Hour)
	c := NewCache(ProviderFunc(func(context.Context) (Credentials, error) {
		calls++
		return Credentials{AccessKeyID: "A", SecretAccessKey: "B", Expires: expires}, nil
	}))
	if NewCache(c) != c {
		t.Error("NewCache wrapped a Cache")
	}
	for range 3 {
		if _, err := c.Retrieve(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Errorf("retrieved %d times, want 1", calls)
	}
	expires = time.Now().Add(expiryWindow - time.Second)
	c.c.Expires = expires
	if _, err := c.Retrieve(context.Background()); err != nil || calls != 2 {
		t.Errorf("credentials about to expire: %d retrievals, %v", calls, err)
	}

	// A caller waiting for another's refresh gives up with its context.
	c.sem <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := c.Retrieve(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Retrieve while another refreshes = %v, want deadline exceeded", err)
	}
	<-c.sem

	empty := NewCache(StaticProvider{})
	if _, err := empty.Retrieve(context.Background()); err == nil {
		t.Error("Retrieve of empty credentials succeeded")
	}
}

func TestCacheRefreshFailure(t *testing.T) {
	var refreshErr error
	creds := Credentials{AccessKeyID: "A", SecretAccessKey: "B", Expires: time.Now().Add(expiryWindow - time.Minute)}
	c := NewCache(ProviderFunc(func(context.Context) (Credentials, error) { return creds, refreshErr }))
	if _, err := c.Retrieve(context.Background()); err != nil {
		t.Fatal(err)
	}
	refreshErr = errors.New("sts is down")
	if got, err := c.Retrieve(context.Background()); err != nil || got != creds {
		t.Errorf("failed refresh of valid credentials = %+v, %v, want the cached ones", got, err)
	}
	c.c.Expires = time.Now().Add(-time.Second)
	if _, err := c.Retrieve(context.Background()); !errors.Is(err, refreshErr) {
		t.Errorf("failed refresh of expired credentials = %v, want %v", err, refreshErr)
	}
}

func TestZeroValues(t *testing.T) {
	if _, err := new(Cache).Retrieve(context.Background()); err == nil {
		t.Error("zero Cache succeeded")
	}
	if _, err := new(TokenSource).Token(context.Background(), "db:5432", "u"); err == nil {
		t.Error("zero TokenSource succeeded")
	}
}

func TestCheckContainerURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"http://127.0.0.1:8080/creds":    true,
		"http://[::1]/creds":             true,
		"http://169.254.170.2/v2/creds":  true,
		"http://169.254.170.23/v1/creds": true,
		"http://[fd00:ec2::23]/v1/creds": true,
		"https://creds.example.com/":     true,
		"http://192.0.2.1/creds":         false,
		"http://169.254.169.254/latest/": false,
		"http:///no-host":                false,
	} {
		if err := checkContainerURL(context.Background(), raw); (err == nil) != ok {
			t.Errorf("checkContainerURL(%q) = %v, want allowed %v", raw, err, ok)
		}
	}
}

func TestContainerRelativeURI(t *testing.T) {
	for uri, ok := range map[string]bool{
		"/v2/credentials/id": true,
		"@example.com/creds": false,
		".example.com/creds": false,
		"v2/credentials/id":  false,
	} {
		t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", uri)
		if _, err := Container(context.Background()); (err == nil) != ok {
			t.Errorf("Container with relative URI %q = %v, want allowed %v", uri, err, ok)
		}
	}
}
