package sensor

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxPolicyArgs = 8
	maxArgBytes   = 512
	// maxTargets bounds how many findings one program can open under one policy.
	// Past it, hits collapse again: a loop over random file names must not fill the
	// findings table.
	maxTargets = 100
	// maxPrograms bounds how many policy+program pairs keep their own targets, so a
	// stream of randomly named binaries cannot grow the sensor's memory without end.
	maxPrograms = 1000
)

// parseArgs flattens Tetragon's captured arguments. Each is an object with a single
// type-named key, such as {"file_arg":{"path":"/etc/shadow"}} or {"int_arg":4}.
func parseArgs(raw []map[string]json.RawMessage) (args []any, target string) {
	for _, a := range raw {
		if len(args) == maxPolicyArgs {
			break
		}
		for kind, body := range a {
			if !strings.HasSuffix(kind, "_arg") {
				continue // "label" and other annotations
			}
			var v any
			if json.Unmarshal(body, &v) != nil {
				continue
			}
			value, t := describeArg(kind, v)
			args = append(args, value)
			if target == "" {
				target = t
			}
		}
	}
	return args, target
}

// describeArg returns what to record for one argument and, when it names a file or a
// remote endpoint, the target it identifies.
func describeArg(kind string, v any) (value any, target string) {
	switch x := v.(type) {
	case string:
		x = clip(x)
		if kind == "string_arg" && strings.HasPrefix(x, "/") {
			return x, x
		}
		return x, ""
	case map[string]any:
		if path, ok := x["path"].(string); ok && path != "" {
			path = clip(path)
			return path, path
		}
		if addr, ok := x["daddr"].(string); ok && addr != "" {
			// The source port changes with every connection and is left out.
			port, _ := x["dport"].(float64)
			endpoint := net.JoinHostPort(addr, strconv.Itoa(int(port)))
			return endpoint, endpoint
		}
		b, err := json.Marshal(x)
		if err != nil {
			return nil, ""
		}
		return clip(string(b)), ""
	default:
		return v, ""
	}
}

func clip(s string) string {
	if len(s) <= maxArgBytes {
		return s
	}
	n := maxArgBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// targetLimiter folds the targets past maxTargets into one finding per policy and
// program, and every target of programs past maxPrograms. It lives as long as the
// sensor process.
type targetLimiter map[string]map[string]bool

func (l targetLimiter) apply(ev *Event) {
	if ev.Target == "" {
		return
	}
	binary := ""
	if ev.Process != nil {
		binary = ev.Process.Binary
	}
	key := ev.PolicyName + "|" + binary
	seen := l[key]
	if seen == nil {
		if len(l) >= maxPrograms {
			ev.Target = "(more targets)"
			return
		}
		seen = map[string]bool{}
		l[key] = seen
	}
	if seen[ev.Target] {
		return
	}
	if len(seen) >= maxTargets {
		ev.Target = "(more targets)"
		return
	}
	seen[ev.Target] = true
}
