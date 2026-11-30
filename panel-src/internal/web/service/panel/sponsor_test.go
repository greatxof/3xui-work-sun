package panel

import (
	"errors"
	"strings"
	"testing"
)

func TestGetSponsorsDisabledAndOffline(t *testing.T) {
	svc := &PanelService{}

	list, err := svc.GetSponsors()
	if err != nil {
		t.Fatalf("GetSponsors() returned unexpected error: %v", err)
	}
	if list == nil || len(list.Sponsors) != 0 {
		t.Fatalf("GetSponsors() = %+v, want empty non-nil SponsorList", list)
	}
	if list.Contact != "" {
		t.Fatalf("GetSponsors().Contact = %q, want empty", list.Contact)
	}

	if _, _, err := svc.GetSponsorLogo("acme.png"); !errors.Is(err, ErrSponsorLogoUnknown) {
		t.Fatalf("GetSponsorLogo() err = %v, want ErrSponsorLogoUnknown", err)
	}
}

func TestPanelUpdaterDecoupledFromUpstream(t *testing.T) {
	svc := &PanelService{}

	if _, err := svc.StartUpdate(); err == nil || !strings.Contains(err.Error(), "3xui-work-sun") {
		t.Fatalf("StartUpdate() err = %v, want disabled error mentioning 3xui-work-sun", err)
	}
	if _, err := svc.StartUpdateChannel(true); err == nil || !strings.Contains(err.Error(), "3xui-work-sun") {
		t.Fatalf("StartUpdateChannel(true) err = %v, want disabled error mentioning 3xui-work-sun", err)
	}

	for _, tag := range []string{"", "v1.0.0"} {
		url := panelReleaseAPIURL(tag)
		if !strings.Contains(url, "greatxof/3xui-work-sun") {
			t.Fatalf("panelReleaseAPIURL(%q) = %q, want greatxof/3xui-work-sun URL", tag, url)
		}
		if strings.Contains(strings.ToLower(url), "mhsanaei") {
			t.Fatalf("panelReleaseAPIURL(%q) unexpectedly references upstream: %q", tag, url)
		}
	}
}
