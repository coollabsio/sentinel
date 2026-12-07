package store

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"math"
)

const dayMs int64 = 86_400_000

const commandJournalDDL = `
CREATE TABLE IF NOT EXISTS command_executions (
    command_id  TEXT PRIMARY KEY,
    request     BLOB NOT NULL,
    result      BLOB,
    status      TEXT NOT NULL CHECK (status IN ('running', 'completed')),
    started_at  INTEGER NOT NULL,
    completed_at INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_command_executions_cleanup
    ON command_executions (status, completed_at);
`

// CommandState is what the journal knows about a command ID. Start returns
// Started, Completed, Interrupted or Conflict; Lookup returns Missing,
// Completed, Interrupted or Conflict.
type CommandState int

const (
	// CommandMissing: the journal has no record of the command.
	CommandMissing CommandState = iota
	// CommandStarted: Start recorded the command as running.
	CommandStarted
	// CommandCompleted: the command finished; its result comes with it.
	CommandCompleted
	// CommandInterrupted: the command started but never finished.
	CommandInterrupted
	// CommandConflict: the ID was used for a different request.
	CommandConflict
)

func (s CommandState) String() string {
	switch s {
	case CommandMissing:
		return "Missing"
	case CommandStarted:
		return "Started"
	case CommandCompleted:
		return "Completed"
	case CommandInterrupted:
		return "Interrupted"
	case CommandConflict:
		return "Conflict"
	}
	return fmt.Sprintf("CommandState(%d)", int(s))
}

// CommandJournal records control commands so a retried command ID replays its
// result instead of running twice.
type CommandJournal struct {
	conn          *conn
	retentionDays uint32
	maxRecords    uint32
}

// OpenCommandJournal opens (creating as needed) the journal at path.
func OpenCommandJournal(path string, retentionDays, maxRecords uint32) (*CommandJournal, error) {
	if err := prepareDir(path, false); err != nil {
		return nil, fmt.Errorf("io: %w", err)
	}
	c, err := openConn(fileDSN(path, ""))
	if err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	return newCommandJournal(c, retentionDays, maxRecords)
}

// OpenCommandJournalInMemory opens an empty in-memory journal.
func OpenCommandJournalInMemory(retentionDays, maxRecords uint32) (*CommandJournal, error) {
	c, err := openConn(":memory:")
	if err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	return newCommandJournal(c, retentionDays, maxRecords)
}

func newCommandJournal(c *conn, retentionDays, maxRecords uint32) (*CommandJournal, error) {
	err := pragmas(c.c,
		fmt.Sprintf("busy_timeout = %d", busyTimeoutMs),
		"journal_mode = WAL",
		"synchronous = FULL",
		// Overwritten pages are zeroed, so a scrubbed request leaves no copy in the file.
		"secure_delete = ON",
	)
	if err == nil {
		_, err = exec(c.c, commandJournalDDL)
	}
	if err == nil {
		err = scrubStoredRequests(c.c)
	}
	if err != nil {
		c.close()
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	return &CommandJournal{conn: c, retentionDays: retentionDays, maxRecords: maxRecords}, nil
}

// Close closes the journal's connection.
func (j *CommandJournal) Close() error { return j.conn.close() }

// Start records commandID as running unless the journal already knows it.
// For a known ID it returns the Lookup state (Completed with the stored
// result, Interrupted or Conflict) and records nothing.
func (j *CommandJournal) Start(commandID string, request []byte, nowMs int64) (CommandState, []byte, error) {
	state, result, err := j.Lookup(commandID, request)
	if err != nil || state != CommandMissing {
		return state, result, err
	}
	err = j.conn.with(func(c *sql.Conn) error {
		_, err := exec(c, "INSERT INTO command_executions (command_id, request, status, started_at) VALUES (?1, ?2, 'running', ?3)",
			commandID, requestDigest(request), nowMs)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return CommandStarted, nil, nil
}

// Lookup returns what the journal knows about commandID. A stored request
// that differs from request is a Conflict. Completed comes with the stored
// result (empty when none was stored).
func (j *CommandJournal) Lookup(commandID string, request []byte) (CommandState, []byte, error) {
	state, result := CommandMissing, []byte(nil)
	err := j.conn.with(func(c *sql.Conn) error {
		var stored, res []byte
		var status string
		err := queryRow(c, "SELECT request, result, status FROM command_executions WHERE command_id = ?1",
			[]any{commandID}, &stored, &res, &status)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case !bytes.Equal(stored, requestDigest(request)):
			state = CommandConflict
		case status == "completed":
			state, result = CommandCompleted, blob(res)
		default:
			state = CommandInterrupted
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return state, result, nil
}

// Finish stores the result of a running command and marks it completed.
func (j *CommandJournal) Finish(commandID string, result []byte, nowMs int64) error {
	return j.conn.with(func(c *sql.Conn) error {
		_, err := exec(c, "UPDATE command_executions SET result = ?2, status = 'completed', completed_at = ?3 WHERE command_id = ?1 AND status = 'running'",
			commandID, blob(result), nowMs)
		return err
	})
}

// Cleanup deletes completed commands older than the retention, then the
// oldest completed commands above maxRecords. Running commands stay. It
// returns the number of rows deleted.
func (j *CommandJournal) Cleanup(nowMs int64) (uint64, error) {
	var deleted uint64
	err := j.conn.with(func(c *sql.Conn) error {
		cutoff := saturatingSub(nowMs, int64(j.retentionDays)*dayMs)
		n, err := exec(c, "DELETE FROM command_executions WHERE status = 'completed' AND completed_at < ?1", cutoff)
		if err != nil {
			return err
		}
		deleted = uint64(n)
		var completed int64
		if err := queryRow(c, "SELECT COUNT(*) FROM command_executions WHERE status = 'completed'", nil, &completed); err != nil {
			return err
		}
		excess := completed - int64(j.maxRecords)
		if excess > 0 {
			n, err := exec(c, `DELETE FROM command_executions WHERE command_id IN (
                    SELECT command_id FROM command_executions
                    WHERE status = 'completed' ORDER BY completed_at ASC LIMIT ?1
                )`, excess)
			if err != nil {
				return err
			}
			deleted += uint64(n)
		}
		return nil
	})
	return deleted, err
}

// requestDigest is the SHA-256 of a request. The journal keeps only the
// digest: a request can hold workload secrets, and the digest is enough to
// detect a reused command ID with a different request (decision 0008).
func requestDigest(request []byte) []byte {
	sum := sha256.Sum256(request)
	return sum[:]
}

// scrubStoredRequests replaces the requests that older versions stored in
// full by their digest.
func scrubStoredRequests(c *sql.Conn) error {
	type stored struct {
		id      string
		request []byte
	}
	rows, err := collect(c, func(r scanner) (stored, error) {
		var v stored
		return v, r.Scan(&v.id, &v.request)
	}, "SELECT command_id, request FROM command_executions WHERE length(request) != 32")
	if err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := exec(c, "UPDATE command_executions SET request = ?2 WHERE command_id = ?1", r.id, requestDigest(r.request)); err != nil {
			return err
		}
	}
	return nil
}

func saturatingSub(a, b int64) int64 {
	d := a - b
	if (b > 0 && d > a) || (b < 0 && d < a) {
		if b > 0 {
			return math.MinInt64
		}
		return math.MaxInt64
	}
	return d
}
