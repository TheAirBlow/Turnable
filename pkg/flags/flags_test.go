package flags

import (
	"errors"
	"testing"
)

func TestApplyAndValidate(t *testing.T) {
	var applied []string
	Register(Def{
		Key:     "test.apply",
		Kind:    KindString,
		Default: "a",
		Validate: func(v string) error {
			if v == "bad" {
				return errors.New("bad value")
			}
			return nil
		},
		Apply: func(v string) { applied = append(applied, v) },
	})

	if err := Set("test.apply", "bad"); err == nil {
		t.Fatal("an invalid value was accepted")
	}
	if err := Set("test.apply", "b"); err != nil {
		t.Fatal(err)
	}
	if err := Set("test.apply", "b"); err != nil {
		t.Fatal(err)
	}

	if want := []string{"a", "b"}; len(applied) != 2 || applied[0] != want[0] || applied[1] != want[1] {
		t.Fatalf("applied = %v, want %v", applied, want)
	}
}
