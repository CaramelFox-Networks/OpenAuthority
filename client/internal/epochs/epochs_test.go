package epochs

import (
	"bytes"
	"os"
	"testing"
)

func TestSameAsTheMonitors(t *testing.T) {
	monitor, err := os.ReadFile("../../../monitor/known-epochs.json")
	if err != nil {
		t.Fatal(err)
	}
	// A Windows checkout may give the monitor's copy CRLF line endings
	if !bytes.Equal(bytes.ReplaceAll(monitor, []byte("\r\n"), []byte("\n")), KnownEpochs) {
		t.Fatal("client/internal/epochs/known-epochs.json differs from monitor/known-epochs.json: copy it over")
	}
}
