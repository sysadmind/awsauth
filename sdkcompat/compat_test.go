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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/sysadmind/awsauth"
)

// Every access key's secret is "secret-" + the key, and its session token
// "token-" + the key, so the fake server can check signatures. Credentials
// that STS issues have the access key ROLE.CALLER, which records the chain
// of roles that produced them.

func secretOf(ak string) string { return "secret-" + ak }

const webIdentityToken = "oidc-token"

var defaultSession = regexp.MustCompile(`^(aws-go-sdk-|awsauth-)?\d+$`)

// fakeAWS serves STS, EC2 instance metadata and a container credentials
// endpoint. It checks every signed STS request with the SDK's signer.
func fakeAWS(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/":
			serveSTS(t, w, r, body)
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			w.Header().Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "21600")
			fmt.Fprint(w, "imds-token")
		case strings.HasPrefix(r.URL.Path, "/latest/"):
			if r.Header.Get("X-Aws-Ec2-Metadata-Token") != "imds-token" {
				http.Error(w, "no token", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/latest/meta-data/iam/security-credentials/":
				fmt.Fprint(w, "ec2role")
			case "/latest/meta-data/iam/security-credentials/ec2role":
				writeJSONCreds(w, "ASIAEC2")
			case "/latest/dynamic/instance-identity/document":
				fmt.Fprint(w, `{"region":"eu-north-1"}`)
			default:
				http.NotFound(w, r)
			}
		case r.URL.Path == "/container":
			if r.Header.Get("Authorization") != "container-token" {
				http.Error(w, `{"code":"denied","message":"bad token"}`, http.StatusForbidden)
				return
			}
			writeJSONCreds(w, "ASIACONTAINER")
		default:
			t.Logf("fake AWS: unexpected %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeJSONCreds(w http.ResponseWriter, ak string) {
	_ = json.NewEncoder(w).Encode(map[string]string{
		"Code": "Success", "AccessKeyId": ak, "SecretAccessKey": secretOf(ak), "Token": "token-" + ak,
		"Expiration": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
}

func serveSTS(t *testing.T, w http.ResponseWriter, r *http.Request, body []byte) {
	form, err := url.ParseQuery(string(body))
	if err != nil {
		t.Errorf("fake STS: %v", err)
		return
	}
	role := form.Get("RoleArn")
	role = role[strings.LastIndex(role, "/")+1:]
	var caller string
	switch form.Get("Action") {
	case "AssumeRoleWithWebIdentity":
		if strings.TrimSpace(form.Get("WebIdentityToken")) != webIdentityToken {
			t.Errorf("fake STS: web identity token %q", form.Get("WebIdentityToken"))
		}
		caller = "webid"
	case "AssumeRole":
		caller = checkSignature(t, r, body)
	default:
		t.Errorf("fake STS: action %q", form.Get("Action"))
		return
	}
	ak := role + "." + caller
	for _, p := range []string{"ExternalId", "DurationSeconds", "RoleSessionName"} {
		if v := form.Get(p); v != "" && !(p == "RoleSessionName" && defaultSession.MatchString(v)) && !(p == "DurationSeconds" && v == "900") {
			ak += "|" + p + "=" + v
		}
	}
	action := form.Get("Action")
	fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult>
  <Credentials>
    <AccessKeyId>%[2]s</AccessKeyId>
    <SecretAccessKey>%[3]s</SecretAccessKey>
    <SessionToken>token-%[2]s</SessionToken>
    <Expiration>%[4]s</Expiration>
  </Credentials>
</%[1]sResult></%[1]sResponse>`, action, ak, secretOf(ak), time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
}

var authRE = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/sts/aws4_request, SignedHeaders=([^,]+), Signature=[0-9a-f]{64}$`)

// checkSignature re-signs r with the SDK's signer and returns its caller's
// access key.
func checkSignature(t *testing.T, r *http.Request, body []byte) string {
	auth := r.Header.Get("Authorization")
	m := authRE.FindStringSubmatch(auth)
	if m == nil {
		t.Errorf("fake STS: malformed Authorization %q", auth)
		return "unsigned"
	}
	ak, region, signed := m[1], m[3], strings.Split(m[4], ";")
	when, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		t.Errorf("fake STS: X-Amz-Date: %v", err)
	}
	re, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), bytes.NewReader(body))
	for _, h := range signed {
		if h != "host" && h != "content-length" && h != "x-amz-date" && h != "x-amz-security-token" {
			re.Header[http.CanonicalHeaderKey(h)] = r.Header.Values(h)
		}
	}
	sum := sha256.Sum256(body)
	creds := aws.Credentials{AccessKeyID: ak, SecretAccessKey: secretOf(ak), SessionToken: r.Header.Get("X-Amz-Security-Token")}
	if err := v4.NewSigner().SignHTTP(context.Background(), creds, re, hex.EncodeToString(sum[:]), "sts", region, when); err != nil {
		t.Errorf("fake STS: %v", err)
	}
	if got := re.Header.Get("Authorization"); got != auth {
		t.Errorf("fake STS: signature differs from the SDK's\n got: %s\n SDK: %s", auth, got)
	}
	if tok := r.Header.Get("X-Amz-Security-Token"); tok != "" && tok != "token-"+ak {
		t.Errorf("fake STS: security token %q for %s", tok, ak)
	}
	return ak
}

type scenario struct {
	name    string
	env     map[string]string
	config  string // shared config file
	creds   string // shared credentials file
	profile string // awsauth.Options.Profile and config.WithSharedConfigProfile
	// want is the expected access key, "ERR" when both must fail, or
	// "UNSUPPORTED" when the SDK must succeed and awsauth must say that it
	// does not support the configuration.
	want       string
	wantRegion string
}

var scenarios = []scenario{
	{name: "env keys", env: map[string]string{"AWS_ACCESS_KEY_ID": "AKIDENV", "AWS_SECRET_ACCESS_KEY": "secret-AKIDENV", "AWS_REGION": "us-east-1"}, want: "AKIDENV", wantRegion: "us-east-1"},
	{name: "env keys, alternate names", env: map[string]string{"AWS_ACCESS_KEY": "AKIDALT", "AWS_SECRET_KEY": "secret-AKIDALT", "AWS_DEFAULT_REGION": "eu-west-1"}, want: "AKIDALT", wantRegion: "eu-west-1"},
	{name: "env keys win over AWS_PROFILE",
		env:   map[string]string{"AWS_ACCESS_KEY_ID": "AKIDENV", "AWS_SECRET_ACCESS_KEY": "secret-AKIDENV", "AWS_PROFILE": "dev"},
		creds: "[dev]\naws_access_key_id = AKIDDEV\naws_secret_access_key = secret-AKIDDEV\n", want: "AKIDENV"},
	{name: "explicit profile wins over env keys", profile: "dev",
		env:   map[string]string{"AWS_ACCESS_KEY_ID": "AKIDENV", "AWS_SECRET_ACCESS_KEY": "secret-AKIDENV"},
		creds: "[dev]\naws_access_key_id = AKIDDEV\naws_secret_access_key = secret-AKIDDEV\n", want: "AKIDDEV"},
	{name: "default profile in credentials file, region in config",
		config: "[default]\nregion = eu-west-1\n",
		creds:  "[default]\naws_access_key_id = AKIDDEF\naws_secret_access_key = secret-AKIDDEF\naws_session_token = token-AKIDDEF\n",
		want:   "AKIDDEF", wantRegion: "eu-west-1"},
	{name: "keys in config file profile", env: map[string]string{"AWS_PROFILE": "dev"},
		config: "[profile dev]\nregion = us-west-2\naws_access_key_id = AKIDCFG\naws_secret_access_key = secret-AKIDCFG\n",
		want:   "AKIDCFG", wantRegion: "us-west-2"},
	{name: "credentials file wins over config file", env: map[string]string{"AWS_PROFILE": "dev"},
		config: "[profile dev]\naws_access_key_id = AKIDCFG\naws_secret_access_key = secret-AKIDCFG\n",
		creds:  "[dev]\naws_access_key_id = AKIDCRED\naws_secret_access_key = secret-AKIDCRED\n",
		want:   "AKIDCRED"},
	{name: "profile default replaces default",
		config: "[default]\nregion = us-east-1\naws_access_key_id = AKIDDEF\naws_secret_access_key = secret-AKIDDEF\n[profile default]\nregion = eu-west-1\n",
		want:   "ASIAEC2", wantRegion: "eu-west-1"},
	{name: "key and secret from different files", env: map[string]string{"AWS_PROFILE": "dev"},
		config: "[profile dev]\naws_access_key_id = AKIDCFG\naws_secret_access_key = secret-AKIDCFG\n",
		creds:  "[dev]\naws_access_key_id = AKIDCRED\n", want: "ERR"},
	{name: "access key without secret", env: map[string]string{"AWS_PROFILE": "dev"},
		creds: "[dev]\naws_access_key_id = AKIDCRED\n", want: "ERR"},
	{name: "config section without profile prefix is ignored", env: map[string]string{"AWS_PROFILE": "dev"},
		config: "[dev]\naws_access_key_id = AKIDCFG\naws_secret_access_key = secret-AKIDCFG\n", want: "ERR"},
	{name: "missing AWS_PROFILE", env: map[string]string{"AWS_PROFILE": "nope"}, want: "ERR"},
	{name: "missing default profile", config: "[profile other]\nregion = us-east-1\n", want: "ASIAEC2"},
	{name: "missing explicit profile", profile: "nope", want: "ERR"},
	{name: "region precedence: AWS_REGION over profile", env: map[string]string{"AWS_PROFILE": "dev", "AWS_REGION": "ap-south-1"},
		config: "[default]\nregion = eu-west-1\n[profile dev]\nregion = us-west-2\n",
		creds:  "[dev]\naws_access_key_id = AKIDDEV\naws_secret_access_key = secret-AKIDDEV\n", want: "AKIDDEV", wantRegion: "ap-south-1"},
	{name: "region of the selected profile", env: map[string]string{"AWS_PROFILE": "dev"},
		config: "[default]\nregion = eu-west-1\n[profile dev]\nregion = us-west-2\n",
		creds:  "[dev]\naws_access_key_id = AKIDDEV\naws_secret_access_key = secret-AKIDDEV\n", want: "AKIDDEV", wantRegion: "us-west-2"},
	{name: "ini syntax", env: map[string]string{"AWS_PROFILE": "dev"},
		config: "# comment\n; another\n[ profile   dev ]\nREGION=us-west-2 # inline\ns3 =\n  max_concurrent_requests = 10\n\taws_access_key_id = NESTED\n",
		creds:  "[dev]\nAWS_ACCESS_KEY_ID=AKIDINI\naws_secret_access_key\t=\tsecret-AKIDINI\n", want: "AKIDINI", wantRegion: "us-west-2"},

	{name: "indented keys", config: "[default]\n  region = us-west-2\n",
		creds: "[default]\n  aws_access_key_id = AKIDIND\n  aws_secret_access_key = secret-AKIDIND\n", want: "AKIDIND", wantRegion: "us-west-2"},
	{name: "indented keys after nested settings",
		config: "[default]\ns3 =\n  region = eu-west-1\nregion = us-west-2\n  aws_access_key_id = AKIDIND\n  aws_secret_access_key = secret-AKIDIND\n", want: "AKIDIND", wantRegion: "us-west-2"},
	{name: "quoted values and colons", config: "[default]\nregion = \"us-west-2\"\n",
		creds: "[default]\naws_access_key_id: 'AKIDQUO'\naws_secret_access_key = \"secret-AKIDQUO\"\n", want: "AKIDQUO", wantRegion: "us-west-2"},

	{name: "assume role from source profile", env: map[string]string{"AWS_PROFILE": "app"},
		config: "[profile app]\nregion = us-east-1\nrole_arn = arn:aws:iam::123456789012:role/app\nsource_profile = base\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "app.AKIDBASE", wantRegion: "us-east-1"},
	{name: "two-hop role chain", env: map[string]string{"AWS_PROFILE": "app"},
		config: "[profile app]\nregion = us-east-1\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = mid\n[profile mid]\nrole_arn = arn:aws:iam::1:role/mid\nsource_profile = base\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "app.mid.AKIDBASE"},
	{name: "static keys end a chain", env: map[string]string{"AWS_PROFILE": "app"},
		config: "[profile app]\nregion = us-east-1\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = mid\n[profile mid]\nrole_arn = arn:aws:iam::1:role/mid\nsource_profile = base\n",
		creds:  "[mid]\naws_access_key_id = AKIDMID\naws_secret_access_key = secret-AKIDMID\n[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "app.mid.AKIDMID"},
	{name: "profile is its own source", env: map[string]string{"AWS_PROFILE": "self", "AWS_REGION": "us-east-1"},
		config: "[profile self]\nrole_arn = arn:aws:iam::1:role/self\nsource_profile = self\n",
		creds:  "[self]\naws_access_key_id = AKIDSELF\naws_secret_access_key = secret-AKIDSELF\n", want: "self.AKIDSELF"},
	{name: "assume role options", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = base\nexternal_id = ext-1\nrole_session_name = exporter\nduration_seconds = 3600\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "app.AKIDBASE|ExternalId=ext-1|DurationSeconds=3600|RoleSessionName=exporter"},
	{name: "short duration_seconds is ignored", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = base\nduration_seconds = 600\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "app.AKIDBASE"},
	{name: "source profile without credentials", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = base\n[profile base]\nregion = us-east-1\n", want: "ERR"},
	{name: "missing source profile", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = nope\n", want: "ERR"},
	{name: "source_profile without role_arn", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nsource_profile = base\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "ERR"},
	{name: "source_profile and credential_source", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = base\ncredential_source = Ec2InstanceMetadata\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "ERR"},
	{name: "role requiring MFA", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = base\nmfa_serial = arn:aws:iam::1:mfa/me\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "ERR"},

	{name: "credential_source Environment", profile: "app",
		env:    map[string]string{"AWS_ACCESS_KEY_ID": "AKIDENV", "AWS_SECRET_ACCESS_KEY": "secret-AKIDENV", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\ncredential_source = Environment\n", want: "app.AKIDENV"},
	{name: "credential_source Ec2InstanceMetadata", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\ncredential_source = Ec2InstanceMetadata\n", want: "app.ASIAEC2"},
	{name: "credential_source EcsContainer", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1", "AWS_CONTAINER_CREDENTIALS_FULL_URI": "{{srv}}/container", "AWS_CONTAINER_AUTHORIZATION_TOKEN": "container-token"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\ncredential_source = EcsContainer\n", want: "app.ASIACONTAINER"},
	{name: "credential_source EcsContainer without endpoint", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\ncredential_source = EcsContainer\n", want: "ERR"},
	{name: "unknown credential_source", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\ncredential_source = Bogus\n", want: "ERR"},

	{name: "web identity from env (IRSA)", env: map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": "{{tokenfile}}", "AWS_ROLE_ARN": "arn:aws:iam::1:role/irsa", "AWS_REGION": "us-east-1"}, want: "irsa.webid", wantRegion: "us-east-1"},
	{name: "web identity session name", env: map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": "{{tokenfile}}", "AWS_ROLE_ARN": "arn:aws:iam::1:role/irsa", "AWS_ROLE_SESSION_NAME": "pod-1", "AWS_REGION": "us-east-1"}, want: "irsa.webid|RoleSessionName=pod-1"},
	{name: "web identity from env without role", env: map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": "{{tokenfile}}", "AWS_REGION": "us-east-1"}, want: "ERR"},
	{name: "env keys win over web identity", env: map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": "{{tokenfile}}", "AWS_ROLE_ARN": "arn:aws:iam::1:role/irsa", "AWS_ACCESS_KEY_ID": "AKIDENV", "AWS_SECRET_ACCESS_KEY": "secret-AKIDENV"}, want: "AKIDENV"},
	{name: "web identity in profile", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/wid\nweb_identity_token_file = {{tokenfile}}\n", want: "wid.webid"},
	{name: "web identity as source profile", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = wid\n[profile wid]\nrole_arn = arn:aws:iam::1:role/wid\nweb_identity_token_file = {{tokenfile}}\n", want: "app.wid.webid"},

	{name: "container endpoint (EKS Pod Identity)", env: map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "{{srv}}/container", "AWS_CONTAINER_AUTHORIZATION_TOKEN": "container-token"}, want: "ASIACONTAINER"},
	{name: "container token file", env: map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "{{srv}}/container", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "{{containertokenfile}}"}, want: "ASIACONTAINER"},
	{name: "container token file wins over token", env: map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "{{srv}}/container", "AWS_CONTAINER_AUTHORIZATION_TOKEN": "wrong", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "{{containertokenfile}}"}, want: "ASIACONTAINER"},
	{name: "container wrong token", env: map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "{{srv}}/container", "AWS_CONTAINER_AUTHORIZATION_TOKEN": "wrong"}, want: "ERR"},
	{name: "container endpoint on a disallowed host", env: map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://192.0.2.1/container"}, want: "ERR"},

	{name: "instance metadata", want: "ASIAEC2"},
	{name: "instance metadata disabled", env: map[string]string{"AWS_EC2_METADATA_DISABLED": "true"}, want: "ERR"},

	{name: "credential_process", env: map[string]string{"AWS_PROFILE": "proc"},
		config: "[profile proc]\ncredential_process = echo '{\"Version\": 1, \"AccessKeyId\": \"AKIDPROC\", \"SecretAccessKey\": \"secret-AKIDPROC\"}'\n", want: "UNSUPPORTED"},
	{name: "credential_process as source profile", env: map[string]string{"AWS_PROFILE": "app", "AWS_REGION": "us-east-1"},
		config: "[profile app]\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = proc\n[profile proc]\ncredential_process = echo '{\"Version\": 1, \"AccessKeyId\": \"AKIDPROC\", \"SecretAccessKey\": \"secret-AKIDPROC\"}'\n", want: "UNSUPPORTED"},
	{name: "environment wins over credential_process", env: map[string]string{"AWS_PROFILE": "proc", "AWS_ACCESS_KEY_ID": "AKIDENV", "AWS_SECRET_ACCESS_KEY": "secret-AKIDENV"},
		config: "[profile proc]\ncredential_process = echo '{\"Version\": 1, \"AccessKeyId\": \"AKIDPROC\", \"SecretAccessKey\": \"secret-AKIDPROC\"}'\n", want: "AKIDENV"},

	{name: "STS endpoint in services section", env: map[string]string{"AWS_PROFILE": "app", "AWS_ENDPOINT_URL_STS": ""},
		config: "[profile app]\nregion = us-east-1\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = base\nservices = local\n[services local]\nsts =\n  endpoint_url = {{srv}}/\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "UNSUPPORTED"},
	{name: "AWS_ENDPOINT_URL_STS wins over services section", env: map[string]string{"AWS_PROFILE": "app"},
		config: "[profile app]\nregion = us-east-1\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = base\nservices = local\n[services local]\nsts =\n  endpoint_url = http://127.0.0.1:1/\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "app.AKIDBASE"},
	{name: "services section for another service", env: map[string]string{"AWS_PROFILE": "app"},
		config: "[profile app]\nregion = us-east-1\nrole_arn = arn:aws:iam::1:role/app\nsource_profile = base\nservices = local\n[services local]\ns3 =\n  endpoint_url = http://127.0.0.1:1/\n",
		creds:  "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = secret-AKIDBASE\n", want: "app.AKIDBASE"},
	{name: "unused STS endpoint in services section", env: map[string]string{"AWS_ENDPOINT_URL_STS": ""},
		config: "[default]\nservices = local\n[services local]\nsts =\n  endpoint_url = http://127.0.0.1:1/\n",
		creds:  "[default]\naws_access_key_id = AKIDDEF\naws_secret_access_key = secret-AKIDDEF\n", want: "AKIDDEF"},
	{name: "instance metadata endpoint in profile", env: map[string]string{"AWS_EC2_METADATA_SERVICE_ENDPOINT": ""},
		config: "[default]\nec2_metadata_service_endpoint = {{srv}}\n", want: "UNSUPPORTED"},
	{name: "instance metadata endpoint in environment wins over profile",
		config: "[default]\nec2_metadata_service_endpoint = http://127.0.0.1:1\n", want: "ASIAEC2"},

	{name: "SSO profile", env: map[string]string{"AWS_PROFILE": "sso"},
		config: "[profile sso]\nsso_session = corp\nsso_account_id = 1\nsso_role_name = r\n[sso-session corp]\nsso_region = us-east-1\nsso_start_url = https://example.awsapps.com/start\n", want: "ERR"},
}

// awsEnv lists the environment variables either implementation reads.
var awsEnv = []string{
	"AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SESSION_TOKEN",
	"AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE", "AWS_DEFAULT_PROFILE",
	"AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
	"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME",
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"AWS_EC2_METADATA_DISABLED", "AWS_EC2_METADATA_SERVICE_ENDPOINT", "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE",
	"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_USE_FIPS_ENDPOINT",
}

type result struct {
	region string
	creds  awsauth.Credentials
	err    error
}

func TestLoadDefaultConfigMatchesSDK(t *testing.T) {
	srv := fakeAWS(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	containerTokenFile := filepath.Join(dir, "container-token")
	if err := os.WriteFile(tokenFile, []byte(webIdentityToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(containerTokenFile, []byte("container-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	expand := strings.NewReplacer("{{srv}}", srv.URL, "{{tokenfile}}", tokenFile, "{{containertokenfile}}", containerTokenFile).Replace

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			for _, k := range awsEnv {
				t.Setenv(k, "")
			}
			t.Setenv("AWS_ENDPOINT_URL_STS", srv.URL+"/")
			t.Setenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", srv.URL)
			for k, v := range map[string]string{"AWS_CONFIG_FILE": sc.config, "AWS_SHARED_CREDENTIALS_FILE": sc.creds} {
				f := filepath.Join(home, k)
				if err := os.WriteFile(f, []byte(expand(v)), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv(k, f)
			}
			for k, v := range sc.env {
				t.Setenv(k, expand(v))
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			sdk := loadSDK(ctx, sc.profile)
			ours := loadOurs(ctx, sc.profile)

			if sc.want == "UNSUPPORTED" {
				if sdk.err != nil {
					t.Fatalf("SDK: %v, want success", sdk.err)
				}
				if ours.err == nil || !strings.Contains(ours.err.Error(), "not supported") {
					t.Fatalf("ours: access key %q, error %v, want a not supported error", ours.creds.AccessKeyID, ours.err)
				}
				return
			}
			if (sdk.err != nil) != (ours.err != nil) {
				t.Fatalf("errors differ\n SDK: %v\nours: %v", sdk.err, ours.err)
			}
			if sc.want == "ERR" {
				if sdk.err == nil {
					t.Fatalf("both succeeded with %s, want errors", sdk.creds.AccessKeyID)
				}
				t.Logf("SDK: %v\nours: %v", sdk.err, ours.err)
				return
			}
			if sdk.err != nil {
				t.Fatalf("both failed\n SDK: %v\nours: %v", sdk.err, ours.err)
			}
			if sdk.region != ours.region {
				t.Errorf("region: SDK %q, ours %q", sdk.region, ours.region)
			}
			if sdk.creds.AccessKeyID != ours.creds.AccessKeyID || sdk.creds.SecretAccessKey != ours.creds.SecretAccessKey || sdk.creds.SessionToken != ours.creds.SessionToken {
				t.Errorf("credentials differ\n SDK: %+v\nours: %+v", sdk.creds, ours.creds)
			}
			// The SDK reports some credentials as expiring five minutes early.
			if sdk.creds.Expires.IsZero() != ours.creds.Expires.IsZero() || sdk.creds.Expires.Sub(ours.creds.Expires).Abs() > 6*time.Minute {
				t.Errorf("expiry: SDK %v, ours %v", sdk.creds.Expires, ours.creds.Expires)
			}
			if ours.creds.AccessKeyID != sc.want {
				t.Errorf("access key %q, want %q", ours.creds.AccessKeyID, sc.want)
			}
			if sc.wantRegion != "" && ours.region != sc.wantRegion {
				t.Errorf("region %q, want %q", ours.region, sc.wantRegion)
			}
		})
	}
}

func loadSDK(ctx context.Context, profile string) result {
	var opts []func(*config.LoadOptions) error
	if profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return result{err: err}
	}
	c, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return result{region: cfg.Region, err: err}
	}
	exp := time.Time{}
	if c.CanExpire {
		exp = c.Expires
	}
	return result{region: cfg.Region, creds: awsauth.Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken, Expires: exp}}
}

func loadOurs(ctx context.Context, profile string) result {
	cfg, err := awsauth.LoadDefaultConfig(ctx, awsauth.Options{Profile: profile})
	if err != nil {
		return result{err: err}
	}
	c, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return result{region: cfg.Region, err: err}
	}
	return result{region: cfg.Region, creds: c}
}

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
