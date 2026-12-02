package service

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func sampleWarpTemplate(withWarpMasque bool) string {
	outbounds := []map[string]any{
		{"tag": "direct", "protocol": "freedom"},
		{"tag": "blocked", "protocol": "blackhole"},
	}
	if withWarpMasque {
		outbounds = append(outbounds, map[string]any{
			"tag":      "warp-masque",
			"protocol": "masque",
		})
	}
	tpl := map[string]any{
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []map[string]any{
				{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
				{"type": "field", "outboundTag": "blocked", "ip": []string{"geoip:private"}},
				{"type": "field", "outboundTag": "direct", "domain": []string{"domain:example.org"}},
			},
		},
	}
	raw, _ := json.Marshal(tpl)
	return string(raw)
}

func TestWarpPresetsCatalogExcludesGoogleFromAIAndRegistersOptionalGoogle(t *testing.T) {
	aiDomains := WarpPresetAIDomains()
	if len(aiDomains) != 12 {
		t.Fatalf("expected 12 AI preset domains, got %d: %v", len(aiDomains), aiDomains)
	}
	for _, d := range aiDomains {
		lower := strings.ToLower(d)
		if strings.Contains(lower, "google") || strings.Contains(lower, "gemini") || strings.Contains(lower, "labs.google") {
			t.Fatalf("AI preset must NOT include Google/Gemini domain %q", d)
		}
	}
	wantAI := []string{
		"openai.com",
		"chatgpt.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"sora.com",
		"anthropic.com",
		"claude.ai",
		"claude.com",
		"perplexity.ai",
		"grok.com",
		"x.ai",
		"copilot.microsoft.com",
	}
	for _, want := range wantAI {
		if !slices.Contains(aiDomains, want) {
			t.Fatalf("AI preset missing expected domain %q", want)
		}
	}

	var googleDef *WarpPresetDefinition
	for _, def := range WarpPresetCatalog() {
		if def.ID == "google" {
			copyDef := def
			googleDef = &copyDef
			break
		}
	}
	if googleDef == nil {
		t.Fatal("expected optional google preset in catalog")
	}
	if googleDef.DefaultBase {
		t.Fatal("google preset must be optional (DefaultBase = false)")
	}
	wantGoogle := []string{
		"domain:google.com",
		"domain:googleapis.com",
		"domain:gstatic.com",
		"domain:googleusercontent.com",
		"domain:ggpht.com",
		"domain:gvt1.com",
		"domain:gvt2.com",
		"domain:labs.google",
		"domain:withgoogle.com",
		"domain:recaptcha.net",
		"domain:1e100.net",
	}
	if !slices.Equal(googleDef.Domains, wantGoogle) {
		t.Fatalf("google preset domains = %v, want %v", googleDef.Domains, wantGoogle)
	}
}

func TestApplyWarpPresetsRequiresWarpMasqueOutbound(t *testing.T) {
	tpl := sampleWarpTemplate(false)
	if _, err := ApplyWarpPresetsToTemplate(tpl, "ai"); err == nil || !strings.Contains(err.Error(), "warp-masque") {
		t.Fatalf("expected error requiring warp-masque outbound, got: %v", err)
	}
}

func TestApplyWarpPresetsIdempotentAndOrderingInvariant(t *testing.T) {
	tpl := sampleWarpTemplate(true)
	once, err := ApplyWarpPresetsToTemplate(tpl, "all")
	if err != nil {
		t.Fatalf("first apply failed: %v", err)
	}
	twice, err := ApplyWarpPresetsToTemplate(once, "all")
	if err != nil {
		t.Fatalf("second apply failed: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(twice), &parsed); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	rules := parsed["routing"].(map[string]any)["rules"].([]any)
	// Expected order: api -> blocked -> ai -> streaming -> antibot -> user direct rule.
	if len(rules) != 6 {
		t.Fatalf("expected 6 rules (no duplicates on re-apply), got %d: %#v", len(rules), rules)
	}
	tags := make([]string, 0, len(rules))
	comments := make([]string, 0, len(rules))
	for _, r := range rules {
		m := r.(map[string]any)
		tags = append(tags, m["outboundTag"].(string))
		c, _ := m["comment"].(string)
		comments = append(comments, c)
	}
	wantTags := []string{"api", "blocked", "warp-masque", "warp-masque", "warp-masque", "direct"}
	if !slices.Equal(tags, wantTags) {
		t.Fatalf("outboundTag order = %v, want %v", tags, wantTags)
	}
	if comments[2] != "3xui-work-sun:warp-preset:ai" ||
		comments[3] != "3xui-work-sun:warp-preset:streaming" ||
		comments[4] != "3xui-work-sun:warp-preset:antibot" {
		t.Fatalf("unexpected managed preset comments: %v", comments)
	}

	snap, err := InspectWarpPresets(twice)
	if err != nil {
		t.Fatalf("InspectWarpPresets failed: %v", err)
	}
	if !snap.HasWarpMasque {
		t.Fatal("expected HasWarpMasque = true")
	}
	for _, p := range snap.Presets {
		wantActive := p.DefaultBase
		if p.Active != wantActive {
			t.Errorf("preset %q active = %v, want %v", p.ID, p.Active, wantActive)
		}
	}

	withGoogle, err := ApplyWarpPresetsToTemplate(twice, "google")
	if err != nil {
		t.Fatalf("apply google failed: %v", err)
	}
	var parsedWithGoogle map[string]any
	if err := json.Unmarshal([]byte(withGoogle), &parsedWithGoogle); err != nil {
		t.Fatalf("unmarshal withGoogle: %v", err)
	}
	rulesWithGoogle := parsedWithGoogle["routing"].(map[string]any)["rules"].([]any)
	tagsWithGoogle := make([]string, 0, len(rulesWithGoogle))
	for _, r := range rulesWithGoogle {
		tagsWithGoogle = append(tagsWithGoogle, r.(map[string]any)["outboundTag"].(string))
	}
	wantTagsWithGoogle := []string{"api", "blocked", "warp-masque", "warp-masque", "warp-masque", "warp-masque", "direct"}
	if !slices.Equal(tagsWithGoogle, wantTagsWithGoogle) {
		t.Fatalf("outboundTag order with google = %v, want %v", tagsWithGoogle, wantTagsWithGoogle)
	}
}

func TestRemoveWarpPresetsPreservesUserRules(t *testing.T) {
	tpl := sampleWarpTemplate(true)
	applied, err := ApplyWarpPresetsToTemplate(tpl, "all")
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	removed, err := RemoveWarpPresetsFromTemplate(applied, "streaming")
	if err != nil {
		t.Fatalf("remove streaming failed: %v", err)
	}
	snap, err := InspectWarpPresets(removed)
	if err != nil {
		t.Fatalf("inspect failed: %v", err)
	}
	for _, p := range snap.Presets {
		if p.ID == "streaming" && p.Active {
			t.Fatal("streaming should be inactive after removal")
		}
		if (p.ID == "ai" || p.ID == "antibot") && !p.Active {
			t.Fatalf("preset %q should remain active", p.ID)
		}
	}

	cleared, err := RemoveWarpPresetsFromTemplate(removed, "all")
	if err != nil {
		t.Fatalf("remove all failed: %v", err)
	}
	var parsed map[string]any
	_ = json.Unmarshal([]byte(cleared), &parsed)
	rules := parsed["routing"].(map[string]any)["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("expected 3 original rules remaining after clear, got %d", len(rules))
	}
}

func TestMutateWarpPresetRollbackOnValidationFailure(t *testing.T) {
	setupSettingTestDB(t)
	settingSvc := &SettingService{}
	xraySettingSvc := &XraySettingService{}
	xraySvc := &XrayService{}
	orig := sampleWarpTemplate(true)
	if err := settingSvc.saveSetting("xrayTemplateConfig", orig); err != nil {
		t.Fatalf("seed xrayTemplateConfig: %v", err)
	}

	prevTestFn := xrayConfigBinaryTestFn
	xrayConfigBinaryTestFn = func(*xray.Config) error {
		return errors.New("simulated xray run -test failure")
	}
	defer func() { xrayConfigBinaryTestFn = prevTestFn }()

	if _, err := xraySettingSvc.ApplyWarpPreset("ai", xraySvc); err == nil {
		t.Fatal("expected error when xray test fails")
	}

	stored, err := settingSvc.GetXrayConfigTemplate()
	if err != nil {
		t.Fatalf("read back xrayTemplateConfig: %v", err)
	}
	if stored != orig {
		t.Fatalf("template was not rolled back on validation failure:\ngot:  %s\nwant: %s", stored, orig)
	}
}

func TestDefaultXrayTemplateHasNoAutoWarpOrManagedPresets(t *testing.T) {
	snap, err := InspectWarpPresets(xrayTemplateConfig)
	if err != nil {
		t.Fatalf("InspectWarpPresets(default) failed: %v", err)
	}
	if snap.HasWarpMasque {
		t.Fatal("default xrayTemplateConfig must not pre-configure warp-masque outbound")
	}
	for _, p := range snap.Presets {
		if p.Active {
			t.Fatalf("default preset %q must be inactive (opt-in only)", p.ID)
		}
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(xrayTemplateConfig), &parsed); err != nil {
		t.Fatalf("unmarshal xrayTemplateConfig: %v", err)
	}
	rules := parsed["routing"].(map[string]any)["rules"].([]any)
	tags := make([]string, 0, len(rules))
	for _, r := range rules {
		tags = append(tags, r.(map[string]any)["outboundTag"].(string))
	}
	if !slices.Equal(tags, []string{"api", "blocked", "blocked"}) {
		t.Fatalf("default routing rule tags = %v, want [api blocked blocked]", tags)
	}
}
