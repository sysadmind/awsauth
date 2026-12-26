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
	"net"
	"time"
)

// TokenSource builds RDS IAM database auth tokens. It resolves the region
// and credentials on first use, as LoadDefaultConfig does, and again on the
// next use if that failed. It is safe for concurrent use; the credentials are
// cached and shared by every token. Use NewTokenSource to create one.
//
// Once resolved, the configuration is not read again. Temporary credentials
// are still renewed, but a change to static keys, in the environment or the
// shared files, needs a new TokenSource.
type TokenSource struct {
	opts Options
	// sem is held while cfg is read or loaded. It is a channel rather than a
	// mutex so that a caller waiting for another's load gives up when its own
	// context is done.
	sem chan struct{}
	cfg *Config
}

// NewTokenSource returns a TokenSource. It does no I/O.
func NewTokenSource(o Options) *TokenSource {
	return &TokenSource{opts: o, sem: make(chan struct{}, 1)}
}

// Token returns an auth token for user at endpoint (host:port), to use as
// the password of a new connection within 15 minutes. The connection must
// use TLS.
//
// The endpoint is signed, so it must be the database's own RDS host name and
// port, not a DNS alias or the address of a tunnel to it. The database must
// also be in the configured region. Token cannot check either: if one is wrong,
// the database rejects the token as a failed login.
func (s *TokenSource) Token(ctx context.Context, endpoint, user string) (string, error) {
	if _, port, err := net.SplitHostPort(endpoint); err != nil || port == "" {
		return "", fmt.Errorf("awsauth: endpoint %q must be host:port", endpoint)
	}
	cfg, err := s.config(ctx)
	if err != nil {
		return "", err
	}
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return "", err
	}
	return BuildAuthToken(endpoint, cfg.Region, user, creds, time.Now()), nil
}

func (s *TokenSource) config(ctx context.Context) (Config, error) {
	if s.sem == nil {
		return Config{}, errors.New("awsauth: TokenSource must be created with NewTokenSource")
	}
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return Config{}, ctx.Err()
	}
	defer func() { <-s.sem }()
	if s.cfg != nil {
		return *s.cfg, nil
	}
	cfg, err := LoadDefaultConfig(ctx, s.opts)
	if err != nil {
		return Config{}, err
	}
	if cfg.Region == "" {
		return Config{}, fmt.Errorf("%w: set a region or AWS_REGION", ErrNoRegion)
	}
	s.cfg = &cfg
	return cfg, nil
}
