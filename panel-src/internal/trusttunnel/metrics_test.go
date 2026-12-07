package trusttunnel

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestQueryClientsFromURLAndTrafficDeltaResetProtection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/clients" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`[{"username":"alice","ip":"198.51.100.20","sessions":2,"inbound":1000,"outbound":5000},{"username":"bob","ip":null,"sessions":0,"inbound":0,"outbound":0}]`))
	}))
	defer srv.Close()

	metrics, err := QueryClientsFromURL(srv.URL + "/clients")
	if err != nil {
		t.Fatalf("QueryClientsFromURL: %v", err)
	}
	if len(metrics) != 2 || metrics[0].Username != "alice" || metrics[0].Inbound != 1000 || metrics[0].Outbound != 5000 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}

	tracker := NewTrafficTracker()
	userMap := map[string]string{"alice": "alice@example.com"}

	// First sample
	inD, clDs, online := tracker.ComputeDeltas(10, "tt-28443", metrics, userMap)
	if inD.Up != 1000 || inD.Down != 5000 {
		t.Fatalf("first sample inbound delta: want up=1000 down=5000, got %+v", inD)
	}
	if len(clDs) != 1 || clDs[0].Email != "alice@example.com" || clDs[0].Up != 1000 || clDs[0].Down != 5000 {
		t.Fatalf("first sample client delta: %+v", clDs)
	}
	if len(online) != 1 || online[0] != "alice@example.com" {
		t.Fatalf("first sample online: %+v", online)
	}

	// Second sample (monotonic increment)
	metrics[0].Inbound = 1600
	metrics[0].Outbound = 7500
	inD2, clDs2, _ := tracker.ComputeDeltas(10, "tt-28443", metrics, userMap)
	if inD2.Up != 600 || inD2.Down != 2500 {
		t.Fatalf("second sample delta: want up=600 down=2500, got %+v", inD2)
	}
	if len(clDs2) != 1 || clDs2[0].Up != 600 || clDs2[0].Down != 2500 {
		t.Fatalf("second sample client delta: %+v", clDs2)
	}

	// Third sample after daemon restart (counters dropped below previous)
	metrics[0].Inbound = 200
	metrics[0].Outbound = 400
	inD3, clDs3, _ := tracker.ComputeDeltas(10, "tt-28443", metrics, userMap)
	if inD3.Up != 200 || inD3.Down != 400 {
		t.Fatalf("post-restart delta must not be negative: want up=200 down=400, got %+v", inD3)
	}
	if len(clDs3) != 1 || clDs3[0].Up != 200 || clDs3[0].Down != 400 {
		t.Fatalf("post-restart client delta: %+v", clDs3)
	}
}
