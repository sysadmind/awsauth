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
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Options override parts of the default configuration.
type Options struct {
	// Region, if set, is used instead of AWS_REGION and the profile's.
	Region string
	// Profile, if set, is used instead of AWS_PROFILE. As with the AWS SDK,
	// setting it also makes the profile take precedence over credentials
	// in the environment.
	Profile string
	// IMDSRegion makes a missing region be looked up, once, in EC2 instance
	// metadata, which the AWS SDK does not do.
	IMDSRegion bool
	// RoleARN, if set, is assumed with the credentials found.
	RoleARN string
	// Role holds the optional parameters for assuming RoleARN.
	Role AssumeRoleOptions
}

// ErrNoRegion is returned when a region is needed and none is configured or,
// with Options.IMDSRegion, found in instance metadata.
var ErrNoRegion = errors.New("awsauth: no AWS region configured")

// Config is a region and the credentials to use there.
type Config struct {
	Region      string
	Credentials *Cache
	// FIPS is whether FIPS endpoints are configured, for AssumeRoleOptions.
	FIPS bool
}

// LoadDefaultConfig resolves the region and credentials the way the AWS SDK
// for Go v2's config.LoadDefaultConfig does, for the settings that matter to
// a long-running service:
//
//   - AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN;
//   - AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN (EKS IRSA);
//   - the profile named by AWS_PROFILE, or default, in the shared config
//     and credentials files (AWS_CONFIG_FILE, AWS_SHARED_CREDENTIALS_FILE),
//     with static keys, role_arn with source_profile or credential_source,
//     or web_identity_token_file;
//   - the ECS and EKS Pod Identity container credentials endpoint;
//   - EC2 instance metadata.
//
// The region comes from AWS_REGION, AWS_DEFAULT_REGION or the profile. Like
// the SDK, it does not ask instance metadata unless Options.IMDSRegion is set.
//
// Profiles that use SSO, console login sessions or credential_process, and
// roles that require MFA, are not supported and return an error. So do an STS
// endpoint in a services section and an instance metadata endpoint in a
// profile, if they would be used: set AWS_ENDPOINT_URL_STS or
// AWS_EC2_METADATA_SERVICE_ENDPOINT instead.
func LoadDefaultConfig(ctx context.Context, o Options) (Config, error) {
	name, explicit := o.Profile, o.Profile != ""
	if name == "" {
		name = firstEnv("AWS_PROFILE", "AWS_DEFAULT_PROFILE")
	}
	named := name != ""
	if !named {
		name = "default"
	}
	sections, err := loadSharedFiles()
	if err != nil {
		return Config{}, err
	}
	prof, err := resolveProfile(sections, name, map[string]bool{})
	var notExist profileNotExistError
	if errors.As(err, &notExist) && !named && string(notExist) == name {
		// As the SDK does, ignore a missing default profile, but not a
		// missing profile that was asked for.
		prof, err = &profile{}, nil
	}
	if err != nil {
		return Config{}, err
	}

	r := resolver{
		region: firstNonEmpty(o.Region, firstEnv("AWS_REGION", "AWS_DEFAULT_REGION"), prof.region),
		fips:   strings.EqualFold(firstNonEmpty(os.Getenv("AWS_USE_FIPS_ENDPOINT"), prof.useFIPS), "true"),
		top:    prof,
	}
	if r.region == "" && o.IMDSRegion {
		if err := r.checkIMDS(); err != nil {
			return Config{}, err
		}
		if r.region, err = IMDSRegion(ctx); err != nil {
			return Config{}, fmt.Errorf("%w (EC2 instance metadata: %v)", ErrNoRegion, err)
		}
	}
	var p *Cache
	switch envKeys := envCredentials(); {
	case explicit:
		p, err = r.fromProfile(ctx, prof)
	case envKeys.HasKeys():
		p = NewCache(StaticProvider(envKeys))
	case os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE") != "":
		p, err = r.webIdentity(os.Getenv("AWS_ROLE_ARN"), os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE"), os.Getenv("AWS_ROLE_SESSION_NAME"))
	default:
		p, err = r.fromProfile(ctx, prof)
	}
	if err != nil {
		return Config{}, err
	}
	if o.RoleARN != "" {
		role := o.Role
		role.FIPS = role.FIPS || r.fips
		if p, err = r.assumeRole(p, o.RoleARN, role); err != nil {
			return Config{}, err
		}
	}
	return Config{Region: r.region, Credentials: p, FIPS: r.fips}, nil
}

type resolver struct {
	region string
	fips   bool
	top    *profile // the selected profile, whose endpoint settings apply
}

// checkSTS returns an error if the profile sets an STS endpoint that the SDK
// would use, rather than send credentials to a different one.
func (r resolver) checkSTS() error {
	if r.top.stsEndpoint == "" || os.Getenv("AWS_ENDPOINT_URL_STS") != "" || envBool("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS") {
		return nil
	}
	return fmt.Errorf("awsauth: profile %q sets an STS endpoint_url in its services section, which is not supported: set AWS_ENDPOINT_URL_STS instead", r.top.name)
}

// checkIMDS is checkSTS for instance metadata.
func (r resolver) checkIMDS() error {
	if r.top.imdsEndpoint == "" || os.Getenv("AWS_EC2_METADATA_SERVICE_ENDPOINT") != "" || envBool("AWS_EC2_METADATA_DISABLED") {
		return nil
	}
	return fmt.Errorf("awsauth: profile %q sets ec2_metadata_service_endpoint or ec2_metadata_service_endpoint_mode, which is not supported: set AWS_EC2_METADATA_SERVICE_ENDPOINT instead", r.top.name)
}

func (r resolver) assumeRole(base Provider, roleARN string, o AssumeRoleOptions) (*Cache, error) {
	if err := r.checkSTS(); err != nil {
		return nil, err
	}
	return AssumeRole(base, r.region, roleARN, o)
}

func (r resolver) webIdentity(roleARN, tokenFile, sessionName string) (*Cache, error) {
	if err := r.checkSTS(); err != nil {
		return nil, err
	}
	return WebIdentity(r.region, roleARN, tokenFile, sessionName, r.fips)
}

func (r resolver) imds() (*Cache, error) {
	if err := r.checkIMDS(); err != nil {
		return nil, err
	}
	return IMDS()
}

// fromProfile follows the SDK's resolveCredsFromProfile.
func (r resolver) fromProfile(ctx context.Context, p *profile) (*Cache, error) {
	var base *Cache
	var err error
	switch {
	case p.source != nil:
		base, err = r.fromProfile(ctx, p.source)
	case p.keys.HasKeys():
		base = NewCache(StaticProvider(p.keys))
	case p.credentialSource != "":
		base, err = r.fromCredentialSource(ctx, p.credentialSource)
	case p.webIdentityTokenFile != "":
		// The web identity role is the profile's role_arn: nothing to chain.
		return r.webIdentity(p.roleARN, p.webIdentityTokenFile, p.roleSessionName)
	case p.sso:
		return nil, fmt.Errorf("awsauth: profile %q uses SSO, which is not supported", p.name)
	case p.login:
		return nil, fmt.Errorf("awsauth: profile %q uses a login session, which is not supported", p.name)
	case p.credentialProcess != "":
		return nil, fmt.Errorf("awsauth: profile %q uses credential_process, which is not supported", p.name)
	case os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") != "" || os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI") != "":
		base, err = Container(ctx)
	default:
		base, err = r.imds()
	}
	if err != nil || p.roleARN == "" {
		return base, err
	}
	if p.mfaSerial != "" {
		return nil, fmt.Errorf("awsauth: profile %q requires MFA, which is not supported", p.name)
	}
	o := AssumeRoleOptions{ExternalID: p.externalID, RoleSessionName: p.roleSessionName, FIPS: r.fips}
	if s, err := strconv.Atoi(p.durationSeconds); err == nil && time.Duration(s)*time.Second > 15*time.Minute {
		o.Duration = time.Duration(s) * time.Second
	}
	return r.assumeRole(base, p.roleARN, o)
}

func (r resolver) fromCredentialSource(ctx context.Context, source string) (*Cache, error) {
	switch source {
	case "Environment":
		return NewCache(StaticProvider(envCredentials())), nil
	case "Ec2InstanceMetadata":
		return r.imds()
	case "EcsContainer":
		if os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") == "" && os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI") == "" {
			return nil, errors.New("awsauth: credential_source is EcsContainer, but neither AWS_CONTAINER_CREDENTIALS_RELATIVE_URI nor AWS_CONTAINER_CREDENTIALS_FULL_URI is set")
		}
		return Container(ctx)
	default:
		return nil, errors.New("awsauth: credential_source must be EcsContainer, Ec2InstanceMetadata or Environment")
	}
}

func envCredentials() Credentials {
	return Credentials{
		AccessKeyID:     firstEnv("AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY"),
		SecretAccessKey: firstEnv("AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY"),
		SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
	}
}

// profile is a resolved shared config profile.
type profile struct {
	name                 string
	region               string
	useFIPS              string
	keys                 Credentials
	roleARN              string
	sourceProfile        string
	credentialSource     string
	webIdentityTokenFile string
	credentialProcess    string
	roleSessionName      string
	externalID           string
	mfaSerial            string
	durationSeconds      string
	stsEndpoint          string // from the profile's services section
	imdsEndpoint         string // or endpoint mode
	sso, login           bool
	source               *profile
}

func (p *profile) hasCredentials() bool {
	return p.sourceProfile != "" || p.credentialSource != "" || p.credentialProcess != "" ||
		p.webIdentityTokenFile != "" || p.sso || p.keys.HasKeys()
}

type profileNotExistError string

func (e profileNotExistError) Error() string {
	return fmt.Sprintf("awsauth: profile %q not found in the shared config or credentials files", string(e))
}

// resolveProfile follows the SDK's SharedConfig.setFromIniSections: it
// resolves name and the chain of source profiles it names. visited holds the
// profiles already in the chain.
func resolveProfile(sections map[string]map[string]string, name string, visited map[string]bool) (*profile, error) {
	s, ok := sections[name]
	if !ok {
		return nil, profileNotExistError(name)
	}
	p := &profile{
		name:                 name,
		region:               s["region"],
		useFIPS:              s["use_fips_endpoint"],
		keys:                 Credentials{AccessKeyID: s["aws_access_key_id"], SecretAccessKey: s["aws_secret_access_key"], SessionToken: s["aws_session_token"]},
		roleARN:              s["role_arn"],
		sourceProfile:        s["source_profile"],
		credentialSource:     s["credential_source"],
		webIdentityTokenFile: s["web_identity_token_file"],
		credentialProcess:    s["credential_process"],
		roleSessionName:      s["role_session_name"],
		externalID:           s["external_id"],
		mfaSerial:            s["mfa_serial"],
		durationSeconds:      s["duration_seconds"],
		stsEndpoint:          sections["services "+s["services"]]["sts.endpoint_url"],
		imdsEndpoint:         firstNonEmpty(s["ec2_metadata_service_endpoint"], s["ec2_metadata_service_endpoint_mode"]),
		sso:                  s["sso_session"] != "" || s["sso_start_url"] != "" || s["sso_region"] != "" || s["sso_account_id"] != "" || s["sso_role_name"] != "",
		login:                s["login_session"] != "",
	}
	if (p.keys.AccessKeyID == "") != (p.keys.SecretAccessKey == "") {
		return nil, fmt.Errorf("awsauth: profile %q needs both aws_access_key_id and aws_secret_access_key, in the same file", name)
	}
	if visited[name] {
		// A profile that is its own source uses its own static keys.
		p.roleARN, p.externalID, p.mfaSerial, p.roleSessionName, p.sourceProfile = "", "", "", "", ""
	} else if (p.sourceProfile != "" || p.credentialSource != "" || p.webIdentityTokenFile != "") && p.roleARN == "" {
		return nil, fmt.Errorf("awsauth: profile %q sets a credential source but no role_arn", name)
	}
	if len(visited) != 0 && p.keys.HasKeys() {
		// Static keys end a chain of source profiles.
		return p, nil
	}
	visited[name] = true
	n := 0
	for _, set := range []bool{p.sourceProfile != "", p.credentialSource != "", p.credentialProcess != "", p.webIdentityTokenFile != ""} {
		if set {
			n++
		}
	}
	if n > 1 {
		return nil, fmt.Errorf("awsauth: profile %q sets more than one of source_profile, credential_source, credential_process and web_identity_token_file", name)
	}
	if p.sourceProfile != "" {
		p.credentialSource, p.credentialProcess, p.webIdentityTokenFile, p.keys, p.sso = "", "", "", Credentials{}, false
		src, err := resolveProfile(sections, p.sourceProfile, visited)
		if err != nil {
			return nil, fmt.Errorf("awsauth: source_profile of %q: %w", name, err)
		}
		if !src.hasCredentials() {
			return nil, fmt.Errorf("awsauth: source_profile %q of %q has no credentials", p.sourceProfile, name)
		}
		p.source = src
	}
	return p, nil
}

// loadSharedFiles reads the shared config and credentials files into
// profiles by name, and the config file's "services NAME" sections. Keys in
// the credentials file win.
func loadSharedFiles() (map[string]map[string]string, error) {
	configFile := firstNonEmpty(os.Getenv("AWS_CONFIG_FILE"), defaultSharedFile("config"))
	credsFile := firstNonEmpty(os.Getenv("AWS_SHARED_CREDENTIALS_FILE"), defaultSharedFile("credentials"))

	sections := map[string]map[string]string{}
	config, err := parseINIFile(configFile)
	if err != nil {
		return nil, err
	}
	for name, kv := range config {
		// In the config file, profiles other than default are "profile NAME".
		if p, ok := strings.CutPrefix(name, "profile "); ok {
			merge(sections, p, kv)
		} else if strings.HasPrefix(name, "services ") {
			merge(sections, name, kv)
		}
	}
	// As in the SDK, [profile default] replaces [default].
	if kv, ok := config["default"]; ok && sections["default"] == nil {
		sections["default"] = kv
	}
	creds, err := parseINIFile(credsFile)
	if err != nil {
		return nil, err
	}
	for name, kv := range creds {
		if kv["aws_access_key_id"] != "" || kv["aws_secret_access_key"] != "" {
			// Never pair a key from one file with a secret from the other.
			delete(sections[name], "aws_access_key_id")
			delete(sections[name], "aws_secret_access_key")
		}
		merge(sections, name, kv)
	}
	return sections, nil
}

// defaultSharedFile returns the path of name in the user's .aws directory, or
// "" if the user has no known home directory. Services may run without HOME
// set, so it then asks the system, as the SDK does.
func defaultSharedFile(name string) string {
	home, _ := os.UserHomeDir()
	if home == "" {
		if u, err := user.Current(); err == nil {
			home = u.HomeDir
		}
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".aws", name)
}

func merge(dst map[string]map[string]string, name string, kv map[string]string) {
	if dst[name] == nil {
		dst[name] = map[string]string{}
	}
	for k, v := range kv {
		dst[name][k] = v
	}
}

// parseINIFile parses an AWS shared config file as the SDK does, except that a
// malformed section header is an error, so that its keys are not taken for the
// previous section's. A missing file is empty.
//
// An indented "key = value" belongs to the key above it if that key has no
// value of its own. This sets "sts.endpoint_url":
//
//	sts =
//	  endpoint_url = https://sts.example.com
//
// Otherwise it is an ordinary key that happens to be indented.
func parseINIFile(path string) (map[string]map[string]string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("awsauth: %w", err)
	}
	sections := map[string]map[string]string{}
	var cur map[string]string // the current section
	var key string            // the last key in it
	for raw := range strings.SplitSeq(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			name, ok := parseSectionHeader(line)
			if !ok {
				return nil, fmt.Errorf("awsauth: %s: malformed section %q", path, line)
			}
			if sections[name] == nil {
				sections[name] = map[string]string{}
			}
			cur, key = sections[name], ""
			continue
		}
		if cur == nil {
			continue
		}
		indented := raw[0] == ' ' || raw[0] == '\t'
		k, v, ok := parseProperty(line)
		switch {
		case !ok && indented && cur[key] != "":
			cur[key] += "\n" + line // continues the value above
		case !ok:
			// Neither a property nor a continuation.
		case indented && key != "" && cur[key] == "":
			cur[key+"."+k] = v
		default:
			key = k
			cur[key] = v
		}
	}
	return sections, nil
}

// parseSectionHeader returns the name in a "[name]" or "[type name]" line,
// which a comment may follow, with a single space after the type.
func parseSectionHeader(line string) (string, bool) {
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if !strings.HasSuffix(line, "]") {
		return "", false
	}
	name := strings.TrimSpace(line[1 : len(line)-1])
	if i := strings.IndexAny(name, " \t"); i >= 0 {
		name = name[:i] + " " + strings.TrimSpace(name[i:])
	}
	return name, true
}

// parseProperty splits a "key = value" or "key: value" line. It lowercases the
// key, and removes a comment that follows whitespace and quotes around the
// value.
func parseProperty(line string) (key, value string, ok bool) {
	for i := 1; i < len(line); i++ {
		if (line[i] == '#' || line[i] == ';') && (line[i-1] == ' ' || line[i-1] == '\t') {
			line = line[:i]
			break
		}
	}
	i := strings.IndexAny(line, "=:")
	if i < 0 {
		return "", "", false
	}
	v := strings.TrimSpace(line[i+1:])
	if n := len(v); n >= 2 && (v[0] == '"' || v[0] == '\'') && v[n-1] == v[0] {
		v = v[1 : n-1]
	}
	return strings.ToLower(strings.TrimSpace(line[:i])), v, true
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}
