package vk

import (
	"slices"
	"sync"
	"testing"

	"github.com/theairblow/turnable/pkg/flags"
)

// accountIDs lists the stored account IDs in order
func accountIDs(t *testing.T) []string {
	t.Helper()
	accounts, err := ListAccounts()
	if err != nil {
		t.Fatal(err)
	}

	ids := make([]string, len(accounts))
	for i, acct := range accounts {
		ids[i] = acct.ID
	}
	return ids
}

func TestReorderAccounts(t *testing.T) {
	if err := flags.Set("data_path", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b", "c"} {
		if err := UpsertAccount(Account{ID: id, Cookie: id}); err != nil {
			t.Fatal(err)
		}
	}

	if err := ReorderAccounts([]string{"c", "a"}); err != nil {
		t.Fatal(err)
	}
	if got := accountIDs(t); !slices.Equal(got, []string{"c", "a", "b"}) {
		t.Fatalf("order after reorder = %v", got)
	}

	if err := ReorderAccounts([]string{"x"}); err == nil {
		t.Fatal("unknown account was accepted")
	}
	if err := ReorderAccounts([]string{"a", "a"}); err == nil {
		t.Fatal("duplicate account was accepted")
	}
	if got := accountIDs(t); !slices.Equal(got, []string{"c", "a", "b"}) {
		t.Fatalf("a refused reorder changed the order: %v", got)
	}

	// Logging in again as the same user keeps its position
	if err := UpsertAccount(Account{ID: "a", Cookie: "fresh"}); err != nil {
		t.Fatal(err)
	}
	if got := accountIDs(t); !slices.Equal(got, []string{"c", "a", "b"}) {
		t.Fatalf("reauth moved the account: %v", got)
	}
}

func TestAccountEvents(t *testing.T) {
	if err := flags.Set("data_path", t.TempDir()); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []AccountEventKind
	SetAccountObserver(func(ev AccountEvent) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, ev.Kind)
	})
	t.Cleanup(func() { SetAccountObserver(nil) })

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	must(UpsertAccount(Account{ID: "a", Cookie: "a"}))
	must(UpsertAccount(Account{ID: "b", Cookie: "b"}))
	must(UpsertAccount(Account{ID: "a", Cookie: "a2"})) // no state change, no event
	must(MarkAccountBad("a", "dead"))
	must(MarkAccountBad("a", "dead")) // already marked for this reason
	must(UpsertAccount(Account{ID: "a", Cookie: "a3", Bad: "dead"}))
	must(UpsertAccount(Account{ID: "a", Cookie: "a4"}))
	must(ReorderAccounts([]string{"b"}))
	must(ReorderAccounts([]string{"b"})) // already in that order
	if removed, err := DeleteAccount("b"); err != nil || !removed {
		t.Fatalf("delete = %v, %v", removed, err)
	}

	want := []AccountEventKind{AccountAdded, AccountAdded, AccountMarkedBad, AccountRestored, AccountReordered, AccountDeleted}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}
