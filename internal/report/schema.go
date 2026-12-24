package report

import (
	_ "embed" // for schema.json

	"github.com/PaulPerigault/rsa-ct-analyzer/internal/analyze"
)

// SchemaVersion is the schema_version of the JSON report. A breaking change of
// the report bumps it, here and in schema.json (rule in the README).
const SchemaVersion = 1

//go:embed schema.json
var schema string

// Schema returns the JSON Schema of the JSON report.
func Schema() string { return schema }

// document is the JSON report as written.
type document struct {
	SchemaVersion int `json:"schema_version"`
	*analyze.Report
}
