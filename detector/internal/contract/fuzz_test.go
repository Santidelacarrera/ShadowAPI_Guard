package contract

import (
	"encoding/json"
	"testing"
)

func FuzzEventValidate(f *testing.F) {
	f.Add([]byte(goldenForFuzz))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"request":{"headers":{"Authorization":"x"},"route":"/a?b"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var e Event
		if json.Unmarshal(data, &e) != nil {
			return
		}
		_ = e.Validate() // must never panic, whatever arrives
		var b Batch
		if json.Unmarshal(data, &b) == nil {
			_ = b.Validate()
		}
		if e.Validate() == nil {
			for k := range e.Request.Headers {
				if ForbiddenHeaders[k] {
					t.Fatalf("a forbidden header passed validation: %s", k)
				}
			}
		}
	})
}

const goldenForFuzz = `{"schema_version":"1.0","event_id":"123e4567-e89b-42d3-a456-426614174000","event_type":"http.transaction","tenant_id":"t","agent_id":"a","observed_at":"2026-11-06T14:30:00.000Z","direction":"inbound","observation_mode":"passive","service":{},"request":{"method":"GET","route":"/a","body_size":0},"security_metadata":{"sensitive_data_captured":false}}`
