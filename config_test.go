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
	"maps"
	"os"
	"path/filepath"
	"testing"
)

func TestParseINIFile(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     map[string]string // of section "s"; nil for an error
	}{
		{"plain", "[s]\na = 1\nB=2\n", map[string]string{"a": "1", "b": "2"}},
		{"windows line endings", "[s]\r\na = 1\r\n\r\nb = 2\r\n", map[string]string{"a": "1", "b": "2"}},
		{"indented", "[s]\n  a = 1\n\tb = 2\n", map[string]string{"a": "1", "b": "2"}},
		{"indented after a value", "[s]\na = 1\n  b = 2\n", map[string]string{"a": "1", "b": "2"}},
		{"nested", "[s]\na =\n  x = 1\n  y = 2\nb = 2\n", map[string]string{"a": "", "a.x": "1", "a.y": "2", "b": "2"}},
		{"nested does not reach the next section", "[t]\na =\n[s]\n  b = 2\n", map[string]string{"b": "2"}},
		{"continuation", "[s]\na = 1\n  more\n", map[string]string{"a": "1\nmore"}},
		{"colon", "[s]\na: 1\nb = x:y\nc: x=y\n", map[string]string{"a": "1", "b": "x:y", "c": "x=y"}},
		{"quotes", "[s]\na = \"1\"\nb = '2' # c\nc = \"\nd = \"x'\n", map[string]string{"a": "1", "b": "2", "c": "\"", "d": "\"x'"}},
		{"comments", "# c\n[s] # c\na = 1 # c\nb = 2\t; c\nc = x#y;z\n  ; c\n", map[string]string{"a": "1", "b": "2", "c": "x#y;z"}},
		{"repeated section", "[s]\na = 1\nb = 1\n[t]\n[s]\na = 2\n", map[string]string{"a": "2", "b": "1"}},
		{"key before any section", "a = 1\n[s]\nb = 2\n", map[string]string{"b": "2"}},
		{"no separator", "[s]\nnonsense\na = 1\n", map[string]string{"a": "1"}},
		{"unclosed section", "[s]\na = 1\n[t\na = 2\n", nil},
		{"text after section", "[s] x\na = 1\n", nil},
	} {
		f := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(f, []byte(tc.in), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := parseINIFile(f)
		if (err != nil) != (tc.want == nil) || !maps.Equal(got["s"], tc.want) {
			t.Errorf("%s: %q, %v, want %q", tc.name, got["s"], err, tc.want)
		}
	}
	if got, err := parseINIFile(filepath.Join(t.TempDir(), "missing")); err != nil || len(got) != 0 {
		t.Errorf("missing file: %v, %v, want empty", got, err)
	}
}

func TestDefaultSharedFileWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	// Never a path relative to the working directory.
	if f := defaultSharedFile("config"); f != "" && !filepath.IsAbs(f) {
		t.Errorf("defaultSharedFile = %q, want an absolute path or none", f)
	}
}
