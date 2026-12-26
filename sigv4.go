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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	algorithm     = "AWS4-HMAC-SHA256"
	amzDateFormat = "20060102T150405Z"
	emptySHA256   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// BuildAuthToken returns an RDS IAM auth token for dbUser at endpoint
// (host:port), valid for 15 minutes from now.
func BuildAuthToken(endpoint, region, dbUser string, c Credentials, now time.Time) string {
	q := url.Values{}
	q.Set("Action", "connect")
	q.Set("DBUser", dbUser)
	q.Set("X-Amz-Expires", "900")
	return presign(endpoint, "/", q, "rds-db", region, c, now)
}

// presign returns host+"?"+query with a SigV4 query-string signature,
// signing only the host header and an empty payload, as RDS expects.
func presign(host, path string, q url.Values, service, region string, c Credentials, now time.Time) string {
	now = now.UTC()
	amzDate := now.Format(amzDateFormat)
	scope := now.Format("20060102") + "/" + region + "/" + service + "/aws4_request"

	q.Set("X-Amz-Algorithm", algorithm)
	q.Set("X-Amz-Credential", c.AccessKeyID+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-SignedHeaders", "host")
	if c.SessionToken != "" {
		q.Set("X-Amz-Security-Token", c.SessionToken)
	}
	query := encodeQuery(q)

	canonical := strings.Join([]string{
		http.MethodGet, path, query,
		"host:" + host + "\n", "host", emptySHA256,
	}, "\n")
	sig := sign(c.SecretAccessKey, now, region, service, amzDate, scope, canonical)
	return host + "?" + query + "&X-Amz-Signature=" + sig
}

// signRequest adds SigV4 headers to req, whose body hashes to payloadHash. It
// also normalizes req's host and query, so that what is sent is what is signed.
func signRequest(req *http.Request, payloadHash, service, region string, c Credentials, now time.Time) {
	now = now.UTC()
	amzDate := now.Format(amzDateFormat)
	scope := now.Format("20060102") + "/" + region + "/" + service + "/aws4_request"

	req.Header.Set("X-Amz-Date", amzDate)
	if c.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}
	req.Header.Del("Content-Length")
	if req.ContentLength > 0 {
		req.Header.Set("Content-Length", strconv.FormatInt(req.ContentLength, 10))
	}
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	if p := req.URL.Port(); req.URL.Scheme == "https" && p == "443" || req.URL.Scheme == "http" && p == "80" {
		req.Host = strings.TrimSuffix(req.Host, ":"+p)
	}

	headers := map[string][]string{"host": {req.Host}}
	for k, vs := range req.Header {
		switch http.CanonicalHeaderKey(k) {
		case "Authorization", "Expect", "Transfer-Encoding", "Uber-Trace-Id", "User-Agent", "X-Amzn-Trace-Id":
			// Not signed: replaced here, or liable to change on the way.
			continue
		}
		for _, v := range vs {
			headers[strings.ToLower(k)] = append(headers[strings.ToLower(k)], strings.Join(strings.Fields(v), " "))
		}
	}
	names := slices.Sorted(maps.Keys(headers))
	var hdrs strings.Builder
	for _, n := range names {
		hdrs.WriteString(n + ":" + strings.Join(headers[n], ",") + "\n")
	}
	signed := strings.Join(names, ";")

	q := req.URL.Query()
	for _, vs := range q {
		slices.Sort(vs)
	}
	req.URL.RawQuery = encodeQuery(q)
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canonical := strings.Join([]string{
		req.Method, escapePath(path), req.URL.RawQuery, hdrs.String(), signed, payloadHash,
	}, "\n")
	sig := sign(c.SecretAccessKey, now, region, service, amzDate, scope, canonical)
	req.Header.Set("Authorization", algorithm+" Credential="+c.AccessKeyID+"/"+scope+
		", SignedHeaders="+signed+", Signature="+sig)
}

func sign(secret string, now time.Time, region, service, amzDate, scope, canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	toSign := algorithm + "\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	k := hmacSHA256([]byte("AWS4"+secret), now.Format("20060102"))
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	return hex.EncodeToString(hmacSHA256(k, toSign))
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// encodeQuery is url.Values.Encode with RFC 3986 escaping of spaces, as SigV4
// requires.
func encodeQuery(q url.Values) string {
	return strings.ReplaceAll(q.Encode(), "+", "%20")
}

// escapePath escapes an escaped path once more, as SigV4 requires for every
// service but S3. PathEscape would leave characters such as ":" alone.
func escapePath(p string) string {
	return strings.ReplaceAll(url.QueryEscape(p), "%2F", "/")
}

func hashHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
