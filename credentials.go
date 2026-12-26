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
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Credentials are AWS credentials. A zero Expires never expires.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expires         time.Time
}

// HasKeys reports whether c has an access key and a secret key.
func (c Credentials) HasKeys() bool { return c.AccessKeyID != "" && c.SecretAccessKey != "" }

// Provider retrieves credentials.
type Provider interface {
	Retrieve(ctx context.Context) (Credentials, error)
}

// ProviderFunc adapts a function to Provider.
type ProviderFunc func(ctx context.Context) (Credentials, error)

// Retrieve calls f.
func (f ProviderFunc) Retrieve(ctx context.Context) (Credentials, error) { return f(ctx) }

// StaticProvider always returns its credentials.
type StaticProvider Credentials

// Retrieve returns p's credentials.
func (p StaticProvider) Retrieve(context.Context) (Credentials, error) { return Credentials(p), nil }

// expiryWindow is how long before they expire cached credentials are renewed.
// Credentials that are issued with less time than this left are not reused,
// except when renewing them fails.
const expiryWindow = 5 * time.Minute

// Cache caches the credentials of a provider until shortly before they
// expire. If renewing them fails, it returns the cached ones for as long as
// they are valid. Callers waiting for another caller's refresh give up when
// their context is done. Use NewCache to create one.
type Cache struct {
	p Provider
	// sem is a lock, held while c is read or refreshed. It is a channel rather
	// than a sync.Mutex so that a caller waiting for another's refresh can give
	// up when its own context is done.
	sem chan struct{}
	c   *Credentials
}

// NewCache returns a cache of p's credentials. A Cache is returned as is.
func NewCache(p Provider) *Cache {
	if c, ok := p.(*Cache); ok {
		return c
	}
	return &Cache{p: p, sem: make(chan struct{}, 1)}
}

// Retrieve returns the cached credentials, retrieving new ones if there are
// none or they are about to expire.
func (c *Cache) Retrieve(ctx context.Context) (Credentials, error) {
	if c == nil || c.sem == nil {
		return Credentials{}, errors.New("awsauth: Cache must be created with NewCache")
	}
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return Credentials{}, ctx.Err()
	}
	defer func() { <-c.sem }()

	// If we have cached credentials and they are not about to expire, return them.
	if c.c != nil && (c.c.Expires.IsZero() || time.Until(c.c.Expires) > expiryWindow) {
		return *c.c, nil
	}

	creds, err := c.p.Retrieve(ctx)
	if err == nil && !creds.HasKeys() {
		err = errors.New("awsauth: provider returned no credentials")
	}
	if err != nil {
		// If we failed to retrieve new credentials, return the cached ones if they are still valid.
		if c.c != nil && time.Now().Before(c.c.Expires) {
			return *c.c, nil
		}
		return Credentials{}, err
	}
	c.c = &creds
	return creds, nil
}

var (
	// stsClient talks to STS, through a proxy if one is configured.
	stsClient = &http.Client{Timeout: 10 * time.Second}
)

// sts calls STS.
type sts struct {
	endpoint string
	region   string
}

// newSTS returns an STS client for region, honoring AWS_ENDPOINT_URL_STS,
// AWS_ENDPOINT_URL and FIPS endpoints.
func newSTS(region string, fips bool) (sts, error) {
	if region == "" {
		return sts{}, fmt.Errorf("%w: STS needs one", ErrNoRegion)
	}
	if !envBool("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS") {
		if u := firstEnv("AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL"); u != "" {
			return sts{endpoint: u, region: region}, nil
		}
	}
	host := "sts."
	if fips && !strings.HasPrefix(region, "us-gov-") { // GovCloud's regular endpoints are FIPS
		host = "sts-fips."
	}
	return sts{endpoint: "https://" + host + region + "." + dnsSuffix(region) + "/", region: region}, nil
}

// dnsSuffix returns the DNS suffix of region's partition.
func dnsSuffix(region string) string {
	for _, p := range []struct{ prefix, suffix string }{
		{"cn-", "amazonaws.com.cn"},
		{"eusc-", "amazonaws.eu"},
		{"us-iso-", "c2s.ic.gov"},
		{"us-isob-", "sc2s.sgov.gov"},
		{"eu-isoe-", "cloud.adc-e.uk"},
		{"us-isof-", "csp.hci.ic.gov"},
	} {
		if strings.HasPrefix(region, p.prefix) {
			return p.suffix
		}
	}
	return "amazonaws.com"
}

// AssumeRoleOptions are the optional parameters of AssumeRole.
type AssumeRoleOptions struct {
	ExternalID      string
	RoleSessionName string
	// Duration of the session; 15 minutes, the AWS SDK's default, if zero.
	Duration time.Duration
	// Tags are the session tags.
	Tags map[string]string
	// FIPS selects STS's FIPS endpoint.
	FIPS bool
}

// AssumeRole returns a cached provider of credentials for roleARN, assumed
// in region with base's credentials.
func AssumeRole(base Provider, region, roleARN string, o AssumeRoleOptions) (*Cache, error) {
	s, err := newSTS(region, o.FIPS)
	if err != nil {
		return nil, err
	}
	return NewCache(ProviderFunc(func(ctx context.Context) (Credentials, error) {
		bc, err := base.Retrieve(ctx)
		if err != nil {
			return Credentials{}, err
		}
		form := stsForm("AssumeRole", roleARN, o.RoleSessionName)
		if o.ExternalID != "" {
			form.Set("ExternalId", o.ExternalID)
		}
		n := 0
		for k, v := range o.Tags {
			n++
			form.Set(fmt.Sprintf("Tags.member.%d.Key", n), k)
			form.Set(fmt.Sprintf("Tags.member.%d.Value", n), v)
		}
		d := o.Duration
		if d <= 0 {
			d = 15 * time.Minute
		}
		form.Set("DurationSeconds", strconv.Itoa(int(d.Seconds())))
		return s.call(ctx, form, &bc)
	})), nil
}

// WebIdentity returns a cached provider of credentials for roleARN, assumed
// in region with the OIDC token in tokenFile, which is read on every refresh
// as EKS rotates it.
func WebIdentity(region, roleARN, tokenFile, sessionName string, fips bool) (*Cache, error) {
	if roleARN == "" {
		return nil, errors.New("awsauth: web identity token file is set but no role ARN")
	}
	s, err := newSTS(region, fips)
	if err != nil {
		return nil, err
	}
	return NewCache(ProviderFunc(func(ctx context.Context) (Credentials, error) {
		tok, err := os.ReadFile(tokenFile)
		if err != nil {
			return Credentials{}, fmt.Errorf("awsauth: reading web identity token: %w", err)
		}
		form := stsForm("AssumeRoleWithWebIdentity", roleARN, sessionName)
		// Sent as is, as the SDK does.
		form.Set("WebIdentityToken", string(tok))
		return s.call(ctx, form, nil)
	})), nil
}

func stsForm(action, roleARN, sessionName string) url.Values {
	if sessionName == "" {
		sessionName = "awsauth-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return url.Values{
		"Action":          {action},
		"Version":         {"2011-06-15"},
		"RoleArn":         {roleARN},
		"RoleSessionName": {sessionName},
	}
}

// call sends an STS query request, signed with signer unless it is nil, and
// parses the credentials in its response.
func (s sts) call(ctx context.Context, form url.Values, signer *Credentials) (Credentials, error) {
	body := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, strings.NewReader(body))
	if err != nil {
		return Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if signer != nil {
		signRequest(req, hashHex([]byte(body)), "sts", s.region, *signer, time.Now())
	}
	resp, err := stsClient.Do(req)
	if err != nil {
		return Credentials{}, fmt.Errorf("awsauth: sts %s: %w", form.Get("Action"), err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Credentials{}, err
	}
	return parseSTS(form.Get("Action"), resp.Status, resp.StatusCode, b)
}

func parseSTS(action, status string, code int, body []byte) (Credentials, error) {
	if code != http.StatusOK {
		return Credentials{}, fmt.Errorf("awsauth: sts %s: %s: %s: %s", action, status, xmlText(body, "Code"), xmlText(body, "Message"))
	}
	c := Credentials{
		AccessKeyID:     xmlText(body, "AccessKeyId"),
		SecretAccessKey: xmlText(body, "SecretAccessKey"),
		SessionToken:    xmlText(body, "SessionToken"),
	}
	if !c.HasKeys() {
		return Credentials{}, fmt.Errorf("awsauth: sts %s: no credentials in response", action)
	}
	exp, err := time.Parse(time.RFC3339, xmlText(body, "Expiration"))
	if err != nil {
		return Credentials{}, fmt.Errorf("awsauth: sts %s: expiration: %w", action, err)
	}
	c.Expires = exp
	return c, nil
}

var xmlUnescaper = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&")

// xmlText returns the unescaped text of the first <name> element in an STS
// response. STS responses are flat, attribute-free elements, which is all
// this handles; it keeps encoding/xml out of the binary.
func xmlText(body []byte, name string) string {
	_, after, ok := strings.Cut(string(body), "<"+name+">")
	if !ok {
		return ""
	}
	v, _, ok := strings.Cut(after, "</"+name+">")
	if !ok {
		return ""
	}
	return xmlUnescaper.Replace(strings.TrimSpace(v))
}


func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func envBool(key string) bool { return strings.EqualFold(os.Getenv(key), "true") }
