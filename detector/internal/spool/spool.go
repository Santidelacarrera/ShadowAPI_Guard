// Package spool is a small durable queue on local disk for events that could not be delivered
// (SaaS down for longer than the retry budget, or the process stopping with events still buffered).
//
// Properties, because the directory holds telemetry about a customer's traffic:
//   - only events that already went through the privacy boundary are ever written (pseudonymous
//     references, templated routes, redacted samples); no credentials or raw identifiers;
//   - directory 0700 and files 0600 (on Unix a directory open to group/others is refused);
//   - bounded: a total byte budget (oldest batches are evicted first, counted) and a maximum age
//     (expired batches are deleted, counted);
//   - atomic: a batch is written to a temporary file and renamed, so a crash never leaves a
//     half-written batch that could be replayed as garbage; unreadable lines are skipped and counted;
//   - not encrypted: protect the volume (disk encryption, restricted mount). See docs.
package spool

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/transport"
)

const (
	ext     = ".batch"
	tmpExt  = ".tmp"
	maxLine = 512 << 10 // a single serialised event is far below this (server.DefaultMaxEventBytes)
)

// Loss reasons (metric label values).
const (
	ReasonFull    = "full"
	ReasonExpired = "expired"
	ReasonCorrupt = "corrupt"
	ReasonTooBig  = "too_big"
)

// Spool is safe for concurrent use.
type Spool struct {
	dir      string
	maxBytes int64
	maxAge   time.Duration
	now      func() time.Time

	mu sync.Mutex
}

// Loss reports events the spool had to give up on.
type Loss struct {
	Reason string
	Events int
}

// Open creates (or reuses) the directory and validates its permissions.
func Open(dir string, maxBytes int64, maxAge time.Duration, now func() time.Time) (*Spool, error) {
	if dir == "" || maxBytes < 1<<20 || maxAge <= 0 {
		return nil, errors.New("spool: directory, a budget of at least 1 MiB and a positive max age are required")
	}
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("spool: create directory: %w", err)
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return nil, errors.New("spool: not a directory")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("spool: directory is accessible to group/others; restrict it to the owner (chmod 700)")
	}
	s := &Spool{dir: dir, maxBytes: maxBytes, maxAge: maxAge, now: now}
	s.cleanTemp()
	return s, nil
}

func (s *Spool) cleanTemp() { // leftovers of a crash during a write
	entries, _ := os.ReadDir(s.dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), tmpExt) {
			_ = os.Remove(filepath.Join(s.dir, e.Name()))
		}
	}
}

type header struct {
	V       int    `json:"v"`
	Events  int    `json:"events"`
	Created string `json:"created"`
}

type fileInfo struct {
	name    string
	size    int64
	created time.Time
	events  int
}

// list returns batches oldest first. File names start with a zero-padded UnixNano, so name order is age order.
func (s *Spool) list() []fileInfo {
	entries, _ := os.ReadDir(s.dir)
	var out []fileInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ext) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		fi := fileInfo{name: e.Name(), size: info.Size(), created: info.ModTime()}
		if ns, err := strconv.ParseInt(strings.SplitN(e.Name(), "-", 2)[0], 10, 64); err == nil {
			fi.created = time.Unix(0, ns) // the name carries the (injectable) clock at write time
		}
		out = append(out, fi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func (s *Spool) countEvents(name string) int {
	f, err := os.Open(filepath.Join(s.dir, name))
	if err != nil {
		return 0
	}
	defer f.Close()
	r := bufio.NewReader(f)
	line, err := r.ReadBytes('\n')
	if err != nil {
		return 0
	}
	var h header
	if json.Unmarshal(line, &h) != nil {
		return 0
	}
	return h.Events
}

// Put persists a batch. It returns the number of events stored and any events lost while making room.
func (s *Spool) Put(items []transport.Item) (stored int, losses []Loss, err error) {
	if len(items) == 0 {
		return 0, nil, nil
	}
	var buf bytes.Buffer
	h, _ := json.Marshal(header{V: 1, Events: len(items), Created: contract.FormatTime(s.now())})
	buf.Write(h)
	buf.WriteByte('\n')
	for _, it := range items {
		buf.Write(it.Raw)
		buf.WriteByte('\n')
	}
	if int64(buf.Len()) > s.maxBytes {
		return 0, []Loss{{ReasonTooBig, len(items)}}, errors.New("spool: batch larger than the whole budget")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	losses = append(losses, s.expireLocked()...)
	losses = append(losses, s.makeRoomLocked(int64(buf.Len()))...)

	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	name := fmt.Sprintf("%020d-%s%s", s.now().UnixNano(), hex.EncodeToString(rnd[:]), ext)
	tmp := filepath.Join(s.dir, name+tmpExt)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, losses, fmt.Errorf("spool: %w", err)
	}
	if _, err = f.Write(buf.Bytes()); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return 0, losses, fmt.Errorf("spool: write: %w", err)
	}
	if err = os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		_ = os.Remove(tmp)
		return 0, losses, fmt.Errorf("spool: commit: %w", err)
	}
	return len(items), losses, nil
}

func (s *Spool) expireLocked() []Loss {
	var out []Loss
	cut := s.now().Add(-s.maxAge)
	for _, fi := range s.list() {
		if fi.created.Before(cut) {
			n := s.countEvents(fi.name)
			_ = os.Remove(filepath.Join(s.dir, fi.name))
			out = append(out, Loss{ReasonExpired, n})
		}
	}
	return out
}

func (s *Spool) makeRoomLocked(need int64) []Loss {
	var out []Loss
	files := s.list()
	var total int64
	for _, f := range files {
		total += f.size
	}
	for _, f := range files { // oldest first
		if total+need <= s.maxBytes {
			break
		}
		n := s.countEvents(f.name)
		if os.Remove(filepath.Join(s.dir, f.name)) == nil {
			total -= f.size
			out = append(out, Loss{ReasonFull, n})
		}
	}
	return out
}

// Next returns the oldest readable batch (its id is the file name) with the events that could be
// decoded and validated, plus losses for expired or corrupt content. ok is false when the spool is empty.
func (s *Spool) Next() (id string, items []transport.Item, losses []Loss, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	losses = append(losses, s.expireLocked()...)
	for _, fi := range s.list() {
		its, bad, err := s.read(fi.name)
		if err != nil || len(its) == 0 {
			n := s.countEvents(fi.name)
			_ = os.Remove(filepath.Join(s.dir, fi.name))
			losses = append(losses, Loss{ReasonCorrupt, max(n, bad)})
			continue
		}
		if bad > 0 {
			losses = append(losses, Loss{ReasonCorrupt, bad})
		}
		return fi.name, its, losses, true
	}
	return "", nil, losses, false
}

func (s *Spool) read(name string) (items []transport.Item, bad int, err error) {
	f, err := os.Open(filepath.Join(s.dir, name))
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	if !sc.Scan() {
		return nil, 0, errors.New("empty")
	}
	var h header
	if err := json.Unmarshal(sc.Bytes(), &h); err != nil || h.V != 1 {
		return nil, 0, errors.New("bad header")
	}
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		var ev contract.Event
		if json.Unmarshal(line, &ev) != nil || ev.Validate() != nil {
			bad++
			continue
		}
		items = append(items, transport.Item{Event: &ev, Raw: line})
	}
	if sc.Err() != nil {
		return items, bad + 1, nil
	}
	return items, bad, nil
}

// Ack removes a delivered batch.
func (s *Spool) Ack(id string) error {
	if strings.ContainsAny(id, `/\`) || !strings.HasSuffix(id, ext) {
		return errors.New("spool: invalid batch id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return os.Remove(filepath.Join(s.dir, id))
}

// Stats returns the number of batches and bytes on disk.
func (s *Spool) Stats() (files int, bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.list() {
		files++
		bytes += f.size
	}
	return files, bytes
}
