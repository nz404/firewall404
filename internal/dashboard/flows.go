package dashboard

import (
	"sync"
	"time"
)

const maxRows = 128

type Flow struct {
	Family      string  `json:"family,omitempty"`
	Offload     string  `json:"offload,omitempty"`
	Proto       string  `json:"proto"`
	Source      string  `json:"source"`
	Destination string  `json:"destination"`
	State       string  `json:"state"`
	TTL         *uint32 `json:"ttl"`
}

type Table struct {
	Available bool   `json:"available"`
	Limited   bool   `json:"limited"`
	Rows      []Flow `json:"rows"`
}

// Share one bounded sample across all admin clients, including during faults.
type Tracker struct {
	mu    sync.Mutex
	at    time.Time
	table Table
}

func (t *Tracker) Read() Table {
	t.mu.Lock()
	defer t.mu.Unlock()
	if time.Since(t.at) >= 5*time.Second {
		t.table = readFlows()
		t.at = time.Now()
	}
	return t.table
}
