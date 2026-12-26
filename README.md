# awsauth

AWS authentication for Go programs, using only the standard library.

awsauth finds AWS credentials the way the AWS SDK does, assumes roles, and uses
the result in two ways:

- **Signed HTTP requests** (SigV4), for Amazon OpenSearch Service, Amazon
  Managed Service for Prometheus and other AWS APIs, with an
  `http.RoundTripper`.
- **Database passwords**: the short-lived tokens for
  [IAM database authentication](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html)
  to Amazon RDS and Aurora, PostgreSQL and MySQL.

It was written for Prometheus exporters, which need this much of AWS and no more.

> **Experimental.** awsauth is tested against the AWS SDK and fake AWS
> endpoints, but not yet against AWS itself. The API may change.

## Design goals

These decide what goes in. When they conflict, the earlier one wins.

1. **Small enough to audit.** This code handles credentials, so one person
   should be able to read all of it in a sitting. Prefer plain code that is
   easy to test over abstraction, and leave a feature out unless
   authentication needs it.
2. **No dependencies.** Only the standard library, enforced by CI. Users take
   on no transitive modules to update, vet or patch. The price is that we
   follow the SDK's behaviour on a best-effort basis, not feature for feature.
3. **Little added to the binary.** The SDK adds about 3.6 MB to a stripped
   exporter; awsauth adds about 0.65 MB, most of it Go's own HTTP client, which
   costs nothing extra in a program that already uses it. Weigh new standard
   library imports too.
4. **Familiar where it counts.** Environment variables, profiles, role
   assumption and workload credentials (IRSA, Pod Identity, ECS, EC2) should
   work the way AWS users expect, in the SDK's order of precedence. A setup
   that works with the SDK should work here or, for a credential source we
   don't support, fail with a clear error rather than use other credentials.

Out of scope: clients for AWS services, S3 (which has signing rules of its
own), streaming request bodies, and configuration file formats such as YAML,
which belong in the programs that use awsauth.

The [`sdkcompat`](sdkcompat) module checks the last goal against the real AWS
SDK for Go v2. It is a separate module, so the SDK never reaches users.

## Usage

### Signing HTTP requests

```go
cfg, err := awsauth.LoadDefaultConfig(ctx, awsauth.Options{
	Region:  region,  // optional; else AWS_REGION, the profile, ...
	RoleARN: roleARN, // optional
})
if err != nil {
	return err
}
rt, err := awsauth.NewRoundTripper(cfg, "es", http.DefaultTransport)
if err != nil {
	return err
}
client := &http.Client{Transport: rt}
```

The service is its SigV4 signing name: `es` for OpenSearch Service, `aps` for
Managed Service for Prometheus. Credentials are first fetched by the first
request; call `cfg.Credentials.Retrieve(ctx)` to check them at startup. Request
bodies are held in memory to be signed.

### Connecting to a database

```go
tokens := awsauth.NewTokenSource(awsauth.Options{Region: region, RoleARN: roleARN}) // both optional

// For each new connection, as its password:
token, err := tokens.Token(ctx, "mydb.abc.us-east-1.rds.amazonaws.com:5432", user)
```

A token is valid for 15 minutes and must be sent over TLS. Credentials are
cached and refreshed shortly before they expire, and if a refresh fails they
are used until they do. The region and credentials are resolved on first use,
and again on the next use if that failed.

`sql.Open` with a DSN fixes the password when the pool is created, so new
connections fail once the token expires. Use `sql.OpenDB` with a connector that
gets a token for each new connection instead.

With [lib/pq](https://github.com/lib/pq), write a small `driver.Connector`.
Always set `sslmode=verify-full` in the DSN, with `sslrootcert` set to the path
of the
[RDS certificate bundle](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html),
or the token may be sent to an impostor or unencrypted:

```go
type connector struct {
	cfg    pq.Config
	tokens *awsauth.TokenSource
}

func (c *connector) Driver() driver.Driver { return &pq.Driver{} }

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	cfg := c.cfg.Clone()
	token, err := c.tokens.Token(ctx, net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))), cfg.User)
	if err != nil {
		return nil, err
	}
	cfg.Password = token
	pc, err := pq.NewConnectorConfig(cfg)
	if err != nil {
		return nil, err
	}
	return pc.Connect(ctx)
}
```

```go
cfg, err := pq.NewConfig(dsn)
if err != nil {
	return err
}
db := sql.OpenDB(&connector{cfg: cfg, tokens: tokens})
```

With [go-sql-driver/mysql](https://github.com/go-sql-driver/mysql), in a
`BeforeConnect` hook. RDS requires the cleartext auth plugin, and the driver does
not insist on TLS for it, so always set `TLS`, or the token may be sent
unencrypted. `rdsCAs` is an `x509.CertPool` with the RDS certificate bundle:

```go
cfg, err := mysql.ParseDSN(dsn)
if err != nil {
	return err
}
cfg.TLS = &tls.Config{RootCAs: rdsCAs}
cfg.AllowCleartextPasswords = true
err = cfg.Apply(mysql.BeforeConnect(func(ctx context.Context, c *mysql.Config) error {
	token, err := tokens.Token(ctx, c.Addr, c.User)
	c.Passwd = token
	return err
}))
if err != nil {
	return err
}
connector, err := mysql.NewConnector(cfg)
if err != nil {
	return err
}
db := sql.OpenDB(connector)
```

## Supported configuration

`Options.RoleARN` is assumed with the credentials found below; `Options.Role`
sets its external ID, session name, duration and session tags.

`LoadDefaultConfig` resolves credentials in the AWS SDK's order:

1. `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
2. `AWS_WEB_IDENTITY_TOKEN_FILE` with `AWS_ROLE_ARN` (EKS IRSA)
3. The profile named by `AWS_PROFILE`, or `default`, in `~/.aws/config` and
   `~/.aws/credentials` (or `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`):
   static keys; `role_arn` with `source_profile` chains or
   `credential_source` (`Environment`, `Ec2InstanceMetadata`,
   `EcsContainer`), `external_id`, `role_session_name`, `duration_seconds`;
   `web_identity_token_file`
4. The ECS or EKS Pod Identity container endpoint
   (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`,
   `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_AUTHORIZATION_TOKEN`,
   `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`)
5. EC2 instance metadata, IMDSv2 (`AWS_EC2_METADATA_DISABLED`,
   `AWS_EC2_METADATA_SERVICE_ENDPOINT`, `AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE`)

The region comes from `AWS_REGION`, `AWS_DEFAULT_REGION` or the profile, and
optionally from instance metadata. STS endpoints follow the region's
partition, `AWS_USE_FIPS_ENDPOINT` or `use_fips_endpoint`, and
`AWS_ENDPOINT_URL_STS`, but not `AWS_ENDPOINT_URL`.

Not supported, with an error rather than a fallback: profiles that use SSO,
console login or `credential_process` (awsauth never runs other programs), and
roles that require MFA. The same goes for an STS `endpoint_url` in a `services`
section and `ec2_metadata_service_endpoint` or its `_mode` in a profile, if they
would be used: set `AWS_ENDPOINT_URL_STS` or `AWS_EC2_METADATA_SERVICE_ENDPOINT`
instead. Also not implemented: retries, the IMDSv1 fallback,
`ca_bundle` and `AWS_CA_BUNDLE`, and dual-stack endpoints.

## Testing

`go test ./...` runs the unit tests. `sdkcompat` is a separate module that
runs each of its scenarios through both `awsauth.LoadDefaultConfig` and the
SDK's `config.LoadDefaultConfig`, against a fake STS, instance metadata and
container endpoint that checks every signature with the SDK's signer, and
requires the same region and credentials, an error from both or, where awsauth
leaves a feature out on purpose, a clear error from awsauth. It also compares
database tokens and signed HTTP requests with the SDK's.

```sh
(cd sdkcompat && go test ./...)
```
