package sub

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestReverseServiceClientsAndPortalInboundsExcludedFromAllSubFormats(t *testing.T) {
	seedSubDB(t)
	db := database.GetDB()

	userIb := seedSubInbound(t, "sub-rev", "user@example.com", 24501, 1, `{"network":"tcp","security":"none"}`)
	// Add a VLESS Simple Reverse bridge client onto the same inbound + subId to ensure it never leaks.
	revRecord := &model.ClientRecord{
		Email:   "rev-bridge-home1@internal",
		SubID:   "sub-rev",
		UUID:    "77777777-7777-4777-8777-777777777777",
		Enable:  true,
		Reverse: `{"tag":"rev-out-home1-xhttp"}`,
	}
	if err := db.Create(revRecord).Error; err != nil {
		t.Fatalf("create reverse client record: %v", err)
	}
	if err := db.Create(&model.ClientInbound{ClientId: revRecord.Id, InboundId: userIb.Id}).Error; err != nil {
		t.Fatalf("attach reverse client record: %v", err)
	}

	portalIb := seedSubInbound(t, "sub-rev", "portal-user@internal", 19447, 2, `{"network":"tcp","security":"none"}`)
	if err := db.Model(portalIb).Update("tag", "REVERSE-PORTAL-VISION-MUX").Error; err != nil {
		t.Fatalf("tag portal mux inbound: %v", err)
	}
	portalIb.Tag = "REVERSE-PORTAL-VISION-MUX"

	clientRevIb := seedSubInbound(t, "sub-rev", "dedic@example.com", 20600, 58, `{"network":"tcp","security":"none"}`)
	if err := db.Model(clientRevIb).Update("tag", "REVERSE-HOME1-VLESS-REALITY-VISION").Error; err != nil {
		t.Fatalf("tag dedicated reverse client inbound: %v", err)
	}

	assertClean := func(t *testing.T, out string) {
		t.Helper()
		if !strings.Contains(out, "24501") {
			t.Fatalf("expected user inbound 24501 in output:\n%s", out)
		}
		if !strings.Contains(out, "20600") {
			t.Fatalf("expected dedicated client reverse-exit inbound 20600 in output:\n%s", out)
		}
		if strings.Contains(out, "77777777-7777-4777-8777-777777777777") || strings.Contains(out, "rev-bridge-home1") {
			t.Fatalf("reverse bridge service client leaked into output:\n%s", out)
		}
		if strings.Contains(out, "19447") || strings.Contains(out, "portal-user") {
			t.Fatalf("REVERSE-PORTAL-* service inbound leaked into output:\n%s", out)
		}
	}

	t.Run("raw", func(t *testing.T) {
		links, _, _, _, err := NewSubService("").GetSubs("sub-rev", "example.com")
		if err != nil {
			t.Fatalf("GetSubs: %v", err)
		}
		assertClean(t, strings.Join(links, "\n"))
	})

	t.Run("clash", func(t *testing.T) {
		out, _, err := NewSubClashService(false, "", false, NewSubService("")).GetClash("sub-rev", "example.com")
		if err != nil {
			t.Fatalf("GetClash: %v", err)
		}
		assertClean(t, out)
	})

	t.Run("json", func(t *testing.T) {
		out, _, err := NewSubJsonService("", "", "", "", NewSubService("")).GetJson("sub-rev", "example.com", false)
		if err != nil {
			t.Fatalf("GetJson: %v", err)
		}
		assertClean(t, out)
	})

	t.Run("export_all_links", func(t *testing.T) {
		svc := NewSubService("")
		links := svc.inboundLinks(userIb)
		joined := strings.Join(links, "\n")
		if strings.Contains(joined, "77777777-7777-4777-8777-777777777777") {
			t.Fatalf("inboundLinks leaked reverse service client: %s", joined)
		}
		if portalLinks := svc.inboundLinks(portalIb); len(portalLinks) != 0 {
			t.Fatalf("REVERSE-PORTAL-* inboundLinks = %v, want empty", portalLinks)
		}
	})
}
