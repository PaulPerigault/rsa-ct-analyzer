package cli_test

import (
	"testing"

	"github.com/PaulPerigault/rsa-ct-analyzer/internal/report"
)

func TestSchemaCommandPrintsTheSchema(t *testing.T) {
	out, _, code := execute(t, "", "schema")
	if code != 0 || out != report.Schema() {
		t.Errorf("code %d, output:\n%s", code, out)
	}
	if _, _, code := execute(t, "", "schema", "extra"); code == 0 {
		t.Error("an argument must be rejected")
	}
}
