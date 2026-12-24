package report_test

import (
	"fmt"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

// validate checks value against the subset of JSON Schema that schema.json uses.
// Any other keyword is an error, so that no constraint is silently ignored.
func validate(schema map[string]any, value any) []string {
	v := &validator{root: schema}
	v.keywords(schema)
	if len(v.errs) == 0 {
		v.check(schema, value, "$")
	}
	return v.errs
}

type validator struct {
	root map[string]any
	errs []string
}

func (v *validator) fail(format string, args ...any) {
	v.errs = append(v.errs, fmt.Sprintf(format, args...))
}

// keywords walks the whole schema, including the parts no value reaches.
func (v *validator) keywords(s map[string]any) {
	for k, arg := range s {
		switch k {
		case "$schema", "title", "description", "$ref", "type", "const", "enum", "required", "pattern":
		case "format":
			if arg != "date-time" {
				v.fail("unsupported format %v", arg)
			}
		case "items", "additionalProperties":
			if sub, ok := arg.(map[string]any); ok {
				v.keywords(sub)
			}
		case "properties", "$defs":
			for _, sub := range arg.(map[string]any) {
				v.keywords(sub.(map[string]any))
			}
		default:
			v.fail("unsupported keyword %q", k)
		}
	}
}

func (v *validator) check(s map[string]any, value any, at string) {
	if ref, ok := s["$ref"].(string); ok {
		defs, _ := v.root["$defs"].(map[string]any)
		target, found := defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
		if !found {
			v.fail("%s: unknown $ref %s", at, ref)
			return
		}
		v.check(target, value, at)
	}
	v.scalar(s, value, at)
	switch val := value.(type) {
	case map[string]any:
		v.object(s, val, at)
	case []any:
		if items, ok := s["items"].(map[string]any); ok {
			for i, item := range val {
				v.check(items, item, fmt.Sprintf("%s[%d]", at, i))
			}
		}
	}
}

func (v *validator) scalar(s map[string]any, value any, at string) {
	if t, ok := s["type"]; ok {
		types, isList := t.([]any)
		if !isList {
			types = []any{t}
		}
		if !slices.ContainsFunc(types, func(name any) bool { return hasType(value, name) }) {
			v.fail("%s: %v is not of type %v", at, value, t)
		}
	}
	same := func(c any) bool { return reflect.DeepEqual(c, value) }
	if c, ok := s["const"]; ok && !same(c) {
		v.fail("%s: %v is not %v", at, value, c)
	}
	if e, ok := s["enum"].([]any); ok && !slices.ContainsFunc(e, same) {
		v.fail("%s: %v is not in %v", at, value, e)
	}
	str, isString := value.(string)
	if p, ok := s["pattern"].(string); ok && isString && !regexp.MustCompile(p).MatchString(str) {
		v.fail("%s: %q does not match %s", at, str, p)
	}
	if _, ok := s["format"]; ok && isString {
		if _, err := time.Parse(time.RFC3339, str); err != nil {
			v.fail("%s: %q is not a date-time", at, str)
		}
	}
}

func (v *validator) object(s, val map[string]any, at string) {
	required, _ := s["required"].([]any)
	for _, k := range required {
		if _, ok := val[k.(string)]; !ok {
			v.fail("%s: missing %v", at, k)
		}
	}
	props, _ := s["properties"].(map[string]any)
	for k, item := range val {
		sub, known := props[k].(map[string]any)
		if !known {
			sub, known = s["additionalProperties"].(map[string]any)
		}
		switch {
		case known:
			v.check(sub, item, at+"."+k)
		case s["additionalProperties"] == false:
			v.fail("%s: unexpected field %q", at, k)
		}
	}
}

func hasType(value, name any) bool {
	switch val := value.(type) {
	case nil:
		return name == "null"
	case bool:
		return name == "boolean"
	case string:
		return name == "string"
	case float64:
		return name == "number" || name == "integer" && val == math.Trunc(val)
	case []any:
		return name == "array"
	case map[string]any:
		return name == "object"
	}
	return false
}
