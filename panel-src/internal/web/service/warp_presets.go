package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

const (
	WarpMasqueOutboundTag = "warp-masque"
	warpPresetCommentPref = "3xui-work-sun:warp-preset:"
)

// WarpPresetDefinition describes one curated routing preset targeting warp-masque.
type WarpPresetDefinition struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	DefaultBase bool     `json:"defaultBase"`
	Domains     []string `json:"domains"`
}

// WarpPresetStatus reports preset metadata along with whether it is active in routing.
type WarpPresetStatus struct {
	WarpPresetDefinition
	Active bool `json:"active"`
}

// WarpPresetsSnapshot summarizes warp-masque availability and all preset states.
type WarpPresetsSnapshot struct {
	HasWarpMasque bool               `json:"hasWarpMasque"`
	Presets       []WarpPresetStatus `json:"presets"`
}

var warpPresetCatalog = []WarpPresetDefinition{
	{
		ID:          "ai",
		Name:        "AI Services",
		Description: "OpenAI/ChatGPT, Anthropic/Claude, Perplexity, Grok/xAI, Copilot",
		DefaultBase: true,
		Domains: []string{
			"domain:openai.com",
			"domain:chatgpt.com",
			"domain:oaistatic.com",
			"domain:oaiusercontent.com",
			"domain:sora.com",
			"domain:anthropic.com",
			"domain:claude.ai",
			"domain:claude.com",
			"domain:perplexity.ai",
			"domain:grok.com",
			"domain:x.ai",
			"domain:copilot.microsoft.com",
		},
	},
	{
		ID:          "streaming",
		Name:        "Streaming",
		Description: "Netflix, Spotify, Disney+, HBO / Max",
		DefaultBase: true,
		Domains: []string{
			"domain:netflix.com",
			"domain:nflxvideo.net",
			"domain:nflxext.com",
			"domain:nflximg.net",
			"domain:nflxso.net",
			"domain:spotify.com",
			"domain:scdn.co",
			"domain:disneyplus.com",
			"domain:bamgrid.com",
			"domain:hbo.com",
			"domain:max.com",
		},
	},
	{
		ID:          "antibot",
		Name:        "Anti-Bot Protected",
		Description: "Reddit, Medium, Archive.org, Quora, LinkedIn, Canva, Notion, Figma",
		DefaultBase: true,
		Domains: []string{
			"domain:reddit.com",
			"domain:redd.it",
			"domain:medium.com",
			"domain:archive.org",
			"domain:quora.com",
			"domain:linkedin.com",
			"domain:canva.com",
			"domain:notion.so",
			"domain:figma.com",
		},
	},
	{
		ID:          "google",
		Name:        "Google / Gemini",
		Description: "Optional full Google / Gemini ecosystem (routes all Google via WARP to avoid /sorry/ IP mismatch; enable only if Gemini is blocked on VPS IP)",
		DefaultBase: false,
		Domains: []string{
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
		},
	},
	{
		ID:          "youtube-antibot",
		Name:        "YouTube Anti-Bot",
		Description: "Optional YouTube domains when DC IP triggers anti-bot checks",
		DefaultBase: false,
		Domains: []string{
			"domain:youtube.com",
			"domain:googlevideo.com",
			"domain:ytimg.com",
		},
	},
}

// WarpPresetCatalog returns a defensive copy of the registered warp-masque presets.
func WarpPresetCatalog() []WarpPresetDefinition {
	out := make([]WarpPresetDefinition, len(warpPresetCatalog))
	for i, def := range warpPresetCatalog {
		def.Domains = slices.Clone(def.Domains)
		out[i] = def
	}
	return out
}

// WarpPresetAIDomains returns bare domain names (without "domain:" prefix) for the AI preset.
func WarpPresetAIDomains() []string {
	for _, def := range warpPresetCatalog {
		if def.ID != "ai" {
			continue
		}
		out := make([]string, 0, len(def.Domains))
		for _, entry := range def.Domains {
			out = append(out, strings.TrimPrefix(entry, "domain:"))
		}
		return out
	}
	return nil
}

func findWarpPreset(id string) (WarpPresetDefinition, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	for _, def := range warpPresetCatalog {
		if def.ID == norm {
			def.Domains = slices.Clone(def.Domains)
			return def, true
		}
	}
	return WarpPresetDefinition{}, false
}

func resolveWarpPresetTargets(name string, includeOptionalOnAll bool) ([]WarpPresetDefinition, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return nil, common.NewError("warp preset name is required")
	}
	if norm == "all" {
		var out []WarpPresetDefinition
		for _, def := range warpPresetCatalog {
			if def.DefaultBase || includeOptionalOnAll {
				def.Domains = slices.Clone(def.Domains)
				out = append(out, def)
			}
		}
		return out, nil
	}
	def, ok := findWarpPreset(norm)
	if !ok {
		return nil, common.NewErrorf("unknown warp-masque preset %q", name)
	}
	return []WarpPresetDefinition{def}, nil
}

func hasOutboundTag(cfg map[string]any, targetTag string) bool {
	outbounds, ok := cfg["outbounds"].([]any)
	if !ok {
		return false
	}
	for _, item := range outbounds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if tag, _ := m["tag"].(string); tag == targetTag {
			return true
		}
	}
	return false
}

func warpPresetComment(id string) string {
	return warpPresetCommentPref + id
}

func managedPresetIDFromRule(rule map[string]any) string {
	comment, _ := rule["comment"].(string)
	if after, ok := strings.CutPrefix(comment, warpPresetCommentPref); ok {
		return strings.TrimSpace(after)
	}
	return ""
}

func isAPIRuleMap(rule map[string]any) bool {
	if outTag, _ := rule["outboundTag"].(string); outTag == "api" {
		return true
	}
	return false
}

func isBlockedRuleMap(rule map[string]any) bool {
	outTag, _ := rule["outboundTag"].(string)
	return outTag == "blocked" || outTag == "block"
}

func buildWarpPresetRule(def WarpPresetDefinition) map[string]any {
	domains := make([]any, len(def.Domains))
	for i, d := range def.Domains {
		domains[i] = d
	}
	return map[string]any{
		"type":        "field",
		"domain":      domains,
		"outboundTag": WarpMasqueOutboundTag,
		"comment":     warpPresetComment(def.ID),
		"enabled":     true,
	}
}

// InspectWarpPresets parses an Xray template JSON string and returns the current preset status.
func InspectWarpPresets(templateJSON string) (WarpPresetsSnapshot, error) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(templateJSON), &cfg); err != nil {
		return WarpPresetsSnapshot{}, err
	}
	active := map[string]bool{}
	if routing, ok := cfg["routing"].(map[string]any); ok {
		if rules, ok := routing["rules"].([]any); ok {
			for _, item := range rules {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if enabled, hasEnabled := m["enabled"].(bool); hasEnabled && !enabled {
					continue
				}
				if id := managedPresetIDFromRule(m); id != "" {
					if tag, _ := m["outboundTag"].(string); tag == WarpMasqueOutboundTag {
						active[id] = true
					}
				}
			}
		}
	}
	snap := WarpPresetsSnapshot{
		HasWarpMasque: hasOutboundTag(cfg, WarpMasqueOutboundTag),
		Presets:       make([]WarpPresetStatus, 0, len(warpPresetCatalog)),
	}
	for _, def := range warpPresetCatalog {
		def.Domains = slices.Clone(def.Domains)
		snap.Presets = append(snap.Presets, WarpPresetStatus{
			WarpPresetDefinition: def,
			Active:               active[def.ID],
		})
	}
	return snap, nil
}

// ApplyWarpPresetsToTemplate idempotently inserts or updates managed warp-masque preset rules
// while preserving the strict ordering invariant: api -> blocked -> warp-masque presets -> user rules.
func ApplyWarpPresetsToTemplate(templateJSON, presetName string) (string, error) {
	targets, err := resolveWarpPresetTargets(presetName, false)
	if err != nil {
		return "", err
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(templateJSON), &cfg); err != nil {
		return "", common.NewError("invalid xray template config:", err)
	}
	if !hasOutboundTag(cfg, WarpMasqueOutboundTag) {
		return "", common.NewError("outbound \"warp-masque\" is not configured in Xray template outbounds")
	}
	targetMap := make(map[string]WarpPresetDefinition, len(targets))
	for _, def := range targets {
		targetMap[def.ID] = def
	}

	routing, _ := cfg["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{"domainStrategy": "AsIs"}
	}
	existingRules, _ := routing["rules"].([]any)

	// Collect preserved managed presets + all other rules, partitioned to enforce ordering.
	var apiRules []any
	var blockedRules []any
	existingManaged := map[string]map[string]any{}
	var otherRules []any

	for _, item := range existingRules {
		m, ok := item.(map[string]any)
		if !ok {
			otherRules = append(otherRules, item)
			continue
		}
		if id := managedPresetIDFromRule(m); id != "" {
			if _, replacing := targetMap[id]; !replacing {
				existingManaged[id] = m
			}
			continue
		}
		if isAPIRuleMap(m) {
			apiRules = append(apiRules, m)
		} else if isBlockedRuleMap(m) {
			blockedRules = append(blockedRules, m)
		} else {
			otherRules = append(otherRules, m)
		}
	}

	var managedOrdered []any
	for _, def := range warpPresetCatalog {
		if targetDef, ok := targetMap[def.ID]; ok {
			managedOrdered = append(managedOrdered, buildWarpPresetRule(targetDef))
		} else if prev, ok := existingManaged[def.ID]; ok {
			managedOrdered = append(managedOrdered, prev)
		}
	}

	finalRules := make([]any, 0, len(apiRules)+len(blockedRules)+len(managedOrdered)+len(otherRules))
	finalRules = append(finalRules, apiRules...)
	finalRules = append(finalRules, blockedRules...)
	finalRules = append(finalRules, managedOrdered...)
	finalRules = append(finalRules, otherRules...)

	routing["rules"] = finalRules
	cfg["routing"] = routing

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// RemoveWarpPresetsFromTemplate removes managed warp-masque preset rules without touching user rules.
func RemoveWarpPresetsFromTemplate(templateJSON, presetName string) (string, error) {
	targets, err := resolveWarpPresetTargets(presetName, true)
	if err != nil {
		return "", err
	}
	removeSet := make(map[string]bool, len(targets))
	for _, def := range targets {
		removeSet[def.ID] = true
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(templateJSON), &cfg); err != nil {
		return "", common.NewError("invalid xray template config:", err)
	}
	routing, _ := cfg["routing"].(map[string]any)
	if routing == nil {
		return templateJSON, nil
	}
	existingRules, _ := routing["rules"].([]any)
	kept := make([]any, 0, len(existingRules))
	for _, item := range existingRules {
		m, ok := item.(map[string]any)
		if ok {
			if id := managedPresetIDFromRule(m); id != "" && removeSet[id] {
				continue
			}
		}
		kept = append(kept, item)
	}
	routing["rules"] = kept
	cfg["routing"] = routing

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// GetWarpPresetsSnapshot returns the current warp-masque preset statuses from saved settings.
func (s *XraySettingService) GetWarpPresetsSnapshot() (WarpPresetsSnapshot, error) {
	tpl, err := s.GetXrayConfigTemplate()
	if err != nil {
		return WarpPresetsSnapshot{}, err
	}
	tpl = UnwrapXrayTemplateConfig(tpl)
	return InspectWarpPresets(tpl)
}

var xrayConfigBinaryTestFn = defaultRunXrayTestOnConfig

func defaultRunXrayTestOnConfig(cfg *xray.Config) error {
	if cfg == nil {
		return nil
	}
	binPath := xray.GetBinaryPath()
	if _, err := os.Stat(binPath); err != nil {
		return nil
	}
	payload, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "xray-preset-test-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "run", "-test", "-c", tmpPath)
	if assetDir := config.GetBinFolderPath(); assetDir != "" {
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assetDir)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("xray run -test failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ApplyWarpPreset updates xrayTemplateConfig with the requested preset, validates the full config,
// persists atomically, and returns the updated preset snapshot.
func (s *XraySettingService) ApplyWarpPreset(presetName string, xraySvc *XrayService) (WarpPresetsSnapshot, error) {
	return s.mutateWarpPreset(presetName, true, xraySvc)
}

// RemoveWarpPreset removes the requested managed preset from xrayTemplateConfig, validates, and persists.
func (s *XraySettingService) RemoveWarpPreset(presetName string, xraySvc *XrayService) (WarpPresetsSnapshot, error) {
	return s.mutateWarpPreset(presetName, false, xraySvc)
}

func (s *XraySettingService) mutateWarpPreset(presetName string, apply bool, xraySvc *XrayService) (WarpPresetsSnapshot, error) {
	origTpl, err := s.GetXrayConfigTemplate()
	if err != nil {
		return WarpPresetsSnapshot{}, err
	}
	cleanTpl := UnwrapXrayTemplateConfig(origTpl)

	var nextTpl string
	if apply {
		nextTpl, err = ApplyWarpPresetsToTemplate(cleanTpl, presetName)
	} else {
		nextTpl, err = RemoveWarpPresetsFromTemplate(cleanTpl, presetName)
	}
	if err != nil {
		return WarpPresetsSnapshot{}, err
	}
	if err := s.SaveXraySetting(nextTpl); err != nil {
		return WarpPresetsSnapshot{}, err
	}

	if xraySvc != nil {
		fullCfg, cfgErr := xraySvc.GetXrayConfig()
		if cfgErr != nil {
			_ = s.saveSetting("xrayTemplateConfig", origTpl)
			return WarpPresetsSnapshot{}, cfgErr
		}
		if testErr := xrayConfigBinaryTestFn(fullCfg); testErr != nil {
			_ = s.saveSetting("xrayTemplateConfig", origTpl)
			return WarpPresetsSnapshot{}, testErr
		}
	}
	return InspectWarpPresets(nextTpl)
}
