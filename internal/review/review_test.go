package review

import (
	"io"
	"strings"
	"testing"
)

func TestPrintLabelsEveryDiagnosticLine(t *testing.T) {
	var report Report
	report.Add("namcap", "tool-diagnostics", Review, "", "app W: first warning\r\n  detail\napp W: second warning\n")
	report.Add("shellcheck", "shellcheck", Review, "PKGBUILD:18:9", "SC2086 warning: Double quote")
	report.Add("recipeaudit", "package-identity", Block, ".SRCINFO", "package names differ from PKGBUILD")
	report.Add("tarcheck", "added", Info, "usr/bin/a\nb", "added to package")

	var out strings.Builder
	report.Print(&out)
	want := "REVIEW  [namcap]         app W: first warning\n" +
		"REVIEW  [namcap]           detail\n" +
		"REVIEW  [namcap]         app W: second warning\n" +
		"REVIEW  [shellcheck]     PKGBUILD:18:9: SC2086 warning: Double quote\n" +
		"BLOCK   [recipeaudit]    .SRCINFO: package names differ from PKGBUILD\n" +
		"INFO    [tarcheck]       usr/bin/a\\nb: added to package\n"
	if out.String() != want {
		t.Fatalf("report output:\n%q\nwant:\n%q", out.String(), want)
	}
}

func TestAnswerDoesNotConsumeNextDecision(t *testing.T) {
	r := strings.NewReader("a\ny\n")
	a, err := Answer(r)
	if a != "a" || err != nil {
		t.Fatal(a, err)
	}
	a, err = Answer(r)
	if a != "y" || err != nil {
		t.Fatal(a, err)
	}
	if _, err = Answer(r); err != io.EOF {
		t.Fatal(err)
	}
}
func TestSafeEscapesTerminalControls(t *testing.T) {
	s := Safe("a\x1b[2J\u202e\nnext")
	if strings.ContainsRune(s, '\x1b') || strings.ContainsRune(s, '\u202e') || !strings.Contains(s, "\nnext") {
		t.Fatal(s)
	}
}
