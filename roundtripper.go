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
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

type roundTripper struct {
	cfg     Config
	service string
	next    http.RoundTripper
}

// NewRoundTripper returns an http.RoundTripper that signs requests to service
// with SigV4 and passes them to next, or to http.DefaultTransport if next is
// nil. The service is its SigV4 signing name, such as "es" for Amazon
// OpenSearch Service or "aps" for Amazon Managed Service for Prometheus.
//
// Request bodies are held in memory to be signed. S3 has signing rules of its
// own and is not supported.
func NewRoundTripper(cfg Config, service string, next http.RoundTripper) (http.RoundTripper, error) {
	switch {
	case cfg.Region == "":
		return nil, fmt.Errorf("%w: signing requests needs one", ErrNoRegion)
	case cfg.Credentials == nil:
		return nil, errors.New("awsauth: signing requests needs credentials")
	case service == "" || service == "s3":
		return nil, fmt.Errorf("awsauth: cannot sign requests to service %q", service)
	}
	if next == nil {
		next = http.DefaultTransport
	}
	return &roundTripper{cfg: cfg, service: service, next: next}, nil
}

// RoundTrip signs and sends a copy of req, as it must not modify req itself.
func (t *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("awsauth: reading request body: %w", err)
		}
	}
	creds, err := t.cfg.Credentials.Retrieve(req.Context())
	if err != nil {
		return nil, err
	}

	r := req.Clone(req.Context())
	r.Body, r.GetBody, r.ContentLength, r.TransferEncoding = http.NoBody, nil, int64(len(body)), nil
	if len(body) > 0 {
		// GetBody lets the transport retry on a new connection.
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		r.Body, _ = r.GetBody()
	}
	cleanPath(r.URL)
	signRequest(r, hashHex(body), t.service, t.cfg.Region, creds, time.Now())
	return t.next.RoundTrip(r)
}

// cleanPath removes duplicate slashes and dot segments, as AWS does before it
// checks a signature. It keeps a trailing slash and escaped characters.
func cleanPath(u *url.URL) {
	escaped := u.EscapedPath()
	p := path.Clean(escaped)
	if p == "." {
		return
	}
	if p != "/" && strings.HasSuffix(escaped, "/") {
		p += "/"
	}
	if unescaped, err := url.PathUnescape(p); err == nil {
		u.Path, u.RawPath = unescaped, p
	}
}
