package probe

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.txt")
	input := "# comment\n\nplain https://a.com turn:1.2.3.4\n\"My Service\" https://b.com\n'Other One' https://c.com/x#y\ninline https://e.com # https://f.com\nbroken \"https://d.com\nlonely\n"
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}

	want := []Service{
		{Name: "plain", URLs: []string{"https://a.com", "turn:1.2.3.4"}},
		{Name: "My Service", URLs: []string{"https://b.com"}},
		{Name: "Other One", URLs: []string{"https://c.com/x"}},
		{Name: "inline", URLs: []string{"https://e.com"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
