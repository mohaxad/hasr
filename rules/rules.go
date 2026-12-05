// Package rules embeds rules.yaml so the binary works with no files beside it.
package rules

import _ "embed"

// YAML is the default rule set.
//
//go:embed rules.yaml
var YAML []byte
