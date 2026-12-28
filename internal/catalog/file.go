package catalog

import (
	"path/filepath"
	"regexp"
	"strings"
)

// SavedFile is the service of a file that was saved without naming one.
const SavedFile = "saved-file"

// IsVars reports whether a file called name is a .env file, whose variables are
// given to programs instead of the file itself.
func IsVars(name string) bool {
	n := strings.ToLower(filepath.Base(name))
	return strings.HasPrefix(n, ".env") || strings.HasSuffix(n, ".env") || strings.Contains(n, ".env.")
}

// The same pattern as the dotenv package for Node, so a file means the same here.
var varsRE = regexp.MustCompile(`(?m)^\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*` + "`(?:\\\\`|[^`])*`" + `|[^#\r\n]+)?\s*(?:#.*)?$`)

// Vars reads the variables in a .env file, in order.
func Vars(text string) (vars [][2]string) {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	for _, m := range varsRE.FindAllStringSubmatch(text, -1) {
		v := strings.TrimSpace(m[2])
		if n := len(v); n > 1 && strings.ContainsRune("'\"`", rune(v[0])) && v[n-1] == v[0] {
			quote := v[0]
			if v = v[1 : n-1]; quote == '"' {
				v = strings.ReplaceAll(strings.ReplaceAll(v, `\n`, "\n"), `\r`, "\r")
			}
		}
		vars = append(vars, [2]string{m[1], v})
	}
	return vars
}

// Files whose programs look for them through an environment variable.
var fileEnvs = []struct {
	env string
	re  *regexp.Regexp
}{
	{"GOOGLE_APPLICATION_CREDENTIALS", regexp.MustCompile(`^\s*\{[^}]*"type"\s*:\s*"(service_account|authorized_user|external_account)"`)},
	{"KUBECONFIG", regexp.MustCompile(`(?m)^kind:\s*Config\s*$`)},
	{"AWS_SHARED_CREDENTIALS_FILE", regexp.MustCompile(`(?m)^\s*aws_secret_access_key\s*=`)},
}

// FileEnv names the variable that tells programs where this file is, or "".
func FileEnv(text string) string {
	for _, f := range fileEnvs {
		if f.re.MatchString(text) {
			return f.env
		}
	}
	return ""
}
