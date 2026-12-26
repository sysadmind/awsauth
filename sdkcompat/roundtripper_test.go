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

package sdkcompat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/sysadmind/awsauth"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRoundTripperMatchesSDK signs each request that awsauth sends again with
// the SDK's signer, and requires the same signature.
func TestRoundTripperMatchesSDK(t *testing.T) {
	creds := aws.Credentials{AccessKeyID: "AKID", SecretAccessKey: "s3cr3t/+=", SessionToken: "tok+/="}
	compare := func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		when, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
		if err != nil {
			return nil, err
		}
		re := r.Clone(context.Background())
		// Neither implementation signs these: the SDK adds its own, and
		// awsauth leaves out Uber-Trace-Id, as prometheus/sigv4 does.
		for _, h := range []string{"Authorization", "X-Amz-Date", "X-Amz-Security-Token", "Uber-Trace-Id"} {
			re.Header.Del(h)
		}
		re.Body = io.NopCloser(bytes.NewReader(body))
		sum := sha256.Sum256(body)
		if err := v4.NewSigner().SignHTTP(context.Background(), creds, re, hex.EncodeToString(sum[:]), "es", "us-east-1", when); err != nil {
			return nil, err
		}
		if got, want := r.Header.Get("Authorization"), re.Header.Get("Authorization"); got != want {
			t.Errorf("signature differs\n got: %s\n SDK: %s", got, want)
		}
		if got, want := r.URL.String(), re.URL.String(); got != want {
			t.Errorf("URL sent %s, SDK %s", got, want)
		}
		if r.Host != re.Host && re.Host != "" {
			t.Errorf("host sent %q, SDK %q", r.Host, re.Host)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	}
	rt, err := awsauth.NewRoundTripper(awsauth.Config{
		Region:      "us-east-1",
		Credentials: awsauth.NewCache(awsauth.StaticProvider{AccessKeyID: creds.AccessKeyID, SecretAccessKey: creds.SecretAccessKey, SessionToken: creds.SessionToken}),
	}, "es", roundTripFunc(compare))
	if err != nil {
		t.Fatal(err)
	}

	for _, url := range []string{
		"https://search.example.com",
		"https://search.example.com/",
		"https://search.example.com/_nodes/stats/",
		"https://search.example.com//a/./b/../c//",
		"https://search.example.com/a%20b/c+d/é/x:y@z,~!*'()&=$;",
		"https://search.example.com/%3Clogs-%7Bnow%2Fd%7D%3E/_stats",
		"https://search.example.com//%3Clogs-%7Bnow%2Fd%7D%3E/_stats",
		"https://search.example.com/logs-*,-.kibana/_search?q=a%3Ab",
		"https://search.example.com/p?b=2&a=z&a=b&q=x+y%20z&empty=&flag&t=~*%2F",
		"https://search.example.com:443/x",
		"https://search.example.com:9200/x",
		"http://search.example.com:80/x",
		"http://[::1]:9200/x",
	} {
		for _, body := range []string{"", "payload"} {
			for _, host := range []string{"", "vpc.example.com"} {
				t.Run(url+" body="+body+" host="+host, func(t *testing.T) {
					req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader([]byte(body)))
					if err != nil {
						t.Fatal(err)
					}
					if host != "" {
						req.Host = host
					}
					req.Header = http.Header{
						"Content-Type": {"application/json"}, "X-Multi": {"  a   b ", "c"}, "Traceparent": {"00-1-2-00"},
						"User-Agent": {"exporter"}, "Uber-Trace-Id": {"1:2"}, "X-Amzn-Trace-Id": {"Root=1"},
						"Authorization": {"Basic dTpw"}, "Content-Length": {"999"},
					}
					if _, err := rt.RoundTrip(req); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}
