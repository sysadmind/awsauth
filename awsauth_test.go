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
	"testing"
	"time"
)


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

}

