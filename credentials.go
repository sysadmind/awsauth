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

