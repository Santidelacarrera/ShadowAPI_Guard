package spool

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func FuzzReadCorruptFiles(f *testing.F) {
	f.Add([]byte("{\"v\":1,\"events\":1}\n{\"not\":\"an event\"}\n"))
	f.Add([]byte("\n\n\n"))
	f.Add([]byte("{\"v\":1,\"events\":99999999}\n"))
	f.Add([]byte{0xff, 0xfe, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := filepath.Join(t.TempDir(), "s")
		s, err := Open(dir, 8<<20, time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "00000000000000000001-aaaaaaaa.batch"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ { // arbitrary bytes on disk must never crash or wedge the queue
			id, items, _, ok := s.Next()
			if !ok {
				break
			}
			for _, it := range items {
				if it.Event == nil || it.Event.Validate() != nil {
					t.Fatal("only valid events may be replayed")
				}
			}
			_ = s.Ack(id)
		}
		if f, _ := s.Stats(); f != 0 {
			t.Fatalf("after draining, no file may remain (got %d)", f)
		}
	})
}
