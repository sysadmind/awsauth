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
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/sysadmind/awsauth"
)


// TestBuildAuthTokenMatchesSDK compares tokens with what the SDK's
// feature/rds/auth.BuildAuthToken does, at a fixed time.
func TestBuildAuthTokenMatchesSDK(t *testing.T) {
	now := time.Date(2026, 12, 19, 13, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		endpoint, region, user string
		c                      awsauth.Credentials
	}{
		{"mydb.abc.us-east-1.rds.amazonaws.com:5432", "us-east-1", "pe_iam", awsauth.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}},
		{"db.cluster-xyz.eu-west-1.rds.amazonaws.com:6432", "eu-west-1", "user with space+plus~tilde@x", awsauth.Credentials{AccessKeyID: "ASIAEXAMPLE", SecretAccessKey: "s3cr3t/+=", SessionToken: "FwoGZXIvYXdzE//////////+token=="}},
		{"10.0.0.1:5432", "cn-north-1", "ünïcode", awsauth.Credentials{AccessKeyID: "A", SecretAccessKey: "B", SessionToken: "C D"}},
	} {
		req, _ := http.NewRequest(http.MethodGet, "https://"+tc.endpoint, nil)
		q := req.URL.Query()
		q.Set("Action", "connect")
		q.Set("DBUser", tc.user)
		q.Set("X-Amz-Expires", "900")
		req.URL.RawQuery = q.Encode()
		u, _, err := v4.NewSigner().PresignHTTP(context.Background(),
			aws.Credentials{AccessKeyID: tc.c.AccessKeyID, SecretAccessKey: tc.c.SecretAccessKey, SessionToken: tc.c.SessionToken},
			req, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "rds-db", tc.region, now)
		if err != nil {
			t.Fatal(err)
		}
		want := strings.TrimPrefix(u, "https://")
		if got := awsauth.BuildAuthToken(tc.endpoint, tc.region, tc.user, tc.c, now); got != want {
			t.Errorf("token differs\n got: %s\nwant: %s", got, want)
		}
	}
}
