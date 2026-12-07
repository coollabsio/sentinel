package store

import (
	"bytes"
	"testing"
)

func start(t *testing.T, j *CommandJournal, id string, request []byte, now int64) (CommandState, []byte) {
	t.Helper()
	state, result, err := j.Start(id, request, now)
	ok(t, err)
	return state, result
}

func TestReplaysACompletedCommandAfterReopeningTheDatabase(t *testing.T) {
	path := tmpPath(t, "journal.sqlite")
	j := must(OpenCommandJournal(path, 7, 100_000))
	if st, _ := start(t, j, "command-1", []byte("request-a"), 1_000); st != CommandStarted {
		t.Fatalf("%v", st)
	}
	ok(t, j.Finish("command-1", []byte("result-a"), 2_000))
	ok(t, j.Close())

	j = must(OpenCommandJournal(path, 7, 100_000))
	defer j.Close()
	st, result := start(t, j, "command-1", []byte("request-a"), 3_000)
	if st != CommandCompleted || !bytes.Equal(result, []byte("result-a")) {
		t.Fatalf("%v %q", st, result)
	}
}

func TestRejectsConflictsAndDoesNotRepeatAnInterruptedCommand(t *testing.T) {
	j := must(OpenCommandJournalInMemory(7, 100_000))
	defer j.Close()
	if st, _ := start(t, j, "command-1", []byte("request-a"), 1_000); st != CommandStarted {
		t.Fatalf("%v", st)
	}
	if st, _ := start(t, j, "command-1", []byte("request-a"), 2_000); st != CommandInterrupted {
		t.Fatalf("%v", st)
	}
	if st, _ := start(t, j, "command-1", []byte("request-b"), 2_000); st != CommandConflict {
		t.Fatalf("%v", st)
	}
}

func TestCleanupRemovesOnlyExpiredOrExcessCompletedCommands(t *testing.T) {
	j := must(OpenCommandJournalInMemory(7, 2))
	defer j.Close()
	day := int64(86_400_000)
	start(t, j, "active", []byte("active"), 0)
	for _, c := range []struct {
		id   string
		time int64
	}{{"expired", 0}, {"old", 8 * day}, {"new", 9 * day}} {
		start(t, j, c.id, []byte(c.id), c.time)
		ok(t, j.Finish(c.id, []byte(c.id), c.time))
	}

	if n := must(j.Cleanup(10 * day)); n != 1 {
		t.Fatalf("deleted %d", n)
	}
	if st, _ := start(t, j, "expired", []byte("expired"), 10*day); st != CommandStarted {
		t.Fatalf("expired: %v", st)
	}
	if st, _ := start(t, j, "active", []byte("active"), 10*day); st != CommandInterrupted {
		t.Fatalf("active: %v", st)
	}
	if st, _ := start(t, j, "old", []byte("old"), 10*day); st != CommandCompleted {
		t.Fatalf("old: %v", st)
	}
	if st, _ := start(t, j, "new", []byte("new"), 10*day); st != CommandCompleted {
		t.Fatalf("new: %v", st)
	}
}
