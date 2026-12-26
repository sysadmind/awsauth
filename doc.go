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

// Package awsauth authenticates to AWS using only the Go standard library. It
// finds a region and credentials in the AWS SDK's order of precedence, assumes
// roles with STS, and uses the result to sign HTTP requests or to build RDS
// IAM database auth tokens.
//
// It is for programs such as Prometheus exporters that need to authenticate
// to AWS without the size and dependencies of the AWS SDK. It does not support
// everything the SDK does: see [LoadDefaultConfig] for the credential sources
// it reads. The package is experimental and its API may change.
//
// # Signing HTTP requests
//
// [NewRoundTripper] signs requests with SigV4, here for Amazon OpenSearch
// Service:
//
//	cfg, err := awsauth.LoadDefaultConfig(ctx, awsauth.Options{RoleARN: roleARN})
//	if err != nil {
//		return err
//	}
//	rt, err := awsauth.NewRoundTripper(cfg, "es", http.DefaultTransport)
//	if err != nil {
//		return err
//	}
//	client := &http.Client{Transport: rt}
//
// # Connecting to a database
//
// A [TokenSource] builds tokens to use as the password of a PostgreSQL or
// MySQL connection to Amazon RDS or Aurora:
//
//	tokens := awsauth.NewTokenSource(awsauth.Options{RoleARN: roleARN})
//
//	// For each new connection:
//	password, err := tokens.Token(ctx, "mydb.abc.us-east-1.rds.amazonaws.com:5432", user)
//
// A token can open connections for 15 minutes, so get one for each new
// connection rather than putting it in the DSN of a connection pool. Send it
// only over TLS, with the server's certificate verified. The README has
// examples for lib/pq and go-sql-driver/mysql.
package awsauth
