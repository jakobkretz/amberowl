package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"log"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

const (
	waiting   = 64  // exchanges that wait for each of the two steps
	batchSize = 500 // entries stored in one transaction
)

// The same tables as in strix/tools/proxy/history_store.py; a test there compares them.
const schema = `
CREATE TABLE IF NOT EXISTS exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    source TEXT NOT NULL,
    protocol TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    is_tls INTEGER NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL,
    ext TEXT NOT NULL,
    error TEXT,
    status INTEGER,
    answered_at REAL,
    roundtrip_ms INTEGER,
    response_length INTEGER,
    request_raw BLOB NOT NULL,
    response_raw BLOB
);
CREATE INDEX IF NOT EXISTS exchanges_by_time ON exchanges (created_at, id);
CREATE INDEX IF NOT EXISTS exchanges_by_host ON exchanges (host COLLATE NOCASE, created_at, id);
CREATE TABLE IF NOT EXISTS scopes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    allowlist TEXT NOT NULL,
    denylist TEXT NOT NULL
);
`

const insert = `INSERT INTO exchanges (created_at, source, protocol, host, port, is_tls, method,
path, query, ext, error, status, answered_at, roundtrip_ms, response_length, request_raw, response_raw)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`

type finished struct {
	host  string
	port  int
	isTLS bool
	*exchange
}

// recorder writes finished exchanges to the history. Full queues make the traffic wait:
// slower traffic is better than lost traffic.
type recorder struct {
	db       *sql.DB
	finished chan finished
	rows     chan []any
	stored   chan struct{}

	mu       sync.Mutex
	sessions map[*session]struct{}
	stopped  bool
}

func openRecorder(path string) (*recorder, error) {
	// It holds real credentials. SQLite gives its side files the rights of this one.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(0o600); err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	pragmas := url.Values{"_pragma": {"busy_timeout(10000)", "journal_mode(WAL)", "synchronous(NORMAL)"}, "_txlock": {"immediate"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: url.PathEscape(path), RawQuery: pragmas.Encode()}).String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(schema); err != nil {
		return nil, err
	}
	r := &recorder{
		db: db, finished: make(chan finished, waiting), rows: make(chan []any, waiting),
		stored: make(chan struct{}), sessions: map[*session]struct{}{},
	}
	var readers sync.WaitGroup
	for range runtime.NumCPU() {
		readers.Go(func() {
			for e := range r.finished {
				r.rows <- e.row()
			}
		})
	}
	go func() { readers.Wait(); close(r.rows) }()
	go r.write()
	return r, nil
}

func (r *recorder) session(host string, port int, isTLS bool) *session {
	s := &session{host: host, port: port, isTLS: isTLS, out: r}
	s.reader = &http1{s: s}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.over = r.stopped
	r.sessions[s] = struct{}{}
	return s
}

func (r *recorder) forget(s *session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.sessions, s)
}

// close records what is unfinished and waits until everything is stored.
func (r *recorder) close(limit time.Duration) {
	r.mu.Lock()
	r.stopped = true
	open := make([]*session, 0, len(r.sessions))
	for s := range r.sessions {
		open = append(open, s)
	}
	r.mu.Unlock()
	for _, s := range open {
		s.end(false, noteStopped)
	}
	close(r.finished)
	select {
	case <-r.stored:
		if err := r.db.Close(); err != nil {
			log.Printf("Could not close the history: %v", err)
		}
	case <-time.After(limit):
		log.Print("The history could not be written in time")
	}
}

func (r *recorder) write() {
	defer close(r.stored)
	batch := make([][]any, 0, batchSize)
	for row := range r.rows {
		batch = append(batch[:0], row)
	fill:
		for len(batch) < batchSize {
			select {
			case next, ok := <-r.rows:
				if !ok {
					break fill
				}
				batch = append(batch, next)
			default:
				break fill
			}
		}
		if err := r.store(batch); err != nil {
			log.Printf("Could not record %d requests: %v", len(batch), err)
		}
	}
}

func (r *recorder) store(batch [][]any) error {
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after the commit
	stmt, err := tx.Prepare(insert)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, row := range batch {
		if _, err = stmt.Exec(row...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// row is the exchange as the history holds it. The request is what was sent; the answer
// is without the framing of chunks and without compression, so that it can be searched.
func (e finished) row() []any {
	notes := e.notes
	if e.request.cut {
		notes = append(notes, cutNote("request body"))
	}
	path, query, _ := strings.Cut(e.path, "?")
	path = text(path)
	var status, answered, roundtrip, length, answer any
	if !e.answerStart.IsZero() {
		body, whole := unpacked(e.answer.data, e.encoding)
		if e.answer.cut || !whole {
			notes = append(notes, "only the beginning of the response body was recorded")
		}
		head := e.answerHead
		if len(e.trailer) > 0 && bytes.HasSuffix(head, []byte("\r\n")) {
			head = append(append(bytes.Clone(head[:len(head)-2]), e.trailer...), "\r\n"...)
		}
		raw := append(bytes.Clone(head), body...)
		if raw == nil {
			raw = []byte{}
		}
		status, answered, length, answer = e.status, seconds(e.answerEnd), len(raw), raw
		if !e.requestEnd.IsZero() {
			roundtrip = max(0, e.answerStart.Sub(e.requestEnd).Milliseconds())
		}
	}
	var problem any
	if len(notes) > 0 {
		problem = text(strings.Join(notes, "; "))
	}
	request := append(append([]byte{}, e.head...), e.request.data...)
	return []any{
		seconds(e.created), "proxy", e.protocol, text(strings.Trim(e.host, "[]")), e.port, e.isTLS,
		text(e.method), path, text(query), extension(path), problem,
		status, answered, roundtrip, length, request, answer,
	}
}

func seconds(t time.Time) float64 { return float64(t.UnixMicro()) / 1e6 }

// text makes any bytes readable. Bytes that are no UTF-8 are shown as \xff.
func text(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var out strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && n == 1 {
			fmt.Fprintf(&out, `\x%02x`, s[0])
		} else {
			out.WriteString(s[:n])
		}
		s = s[n:]
	}
	return out.String()
}

// extension is the part of the file name after its last dot, as in history_store.py.
func extension(path string) string {
	name := strings.TrimRight(path, "/")
	name = strings.TrimLeft(name[strings.LastIndexByte(name, '/')+1:], ".")
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return ""
}
