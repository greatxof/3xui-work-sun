package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

type embeddedIntegrityMeta struct {
	SHA256       string `json:"sha256"`
	WrittenAtUTC string `json:"written_at_utc"`
}

type integritySidecarPayload struct {
	Schema       int    `json:"schema"`
	SHA256       string `json:"sha256"`
	Size         int    `json:"size"`
	Target       string `json:"target"`
	WrittenAtUTC string `json:"written_at_utc"`
}

func integritySidecarPath(statePath string) string {
	return statePath + ".integrity.json"
}

// escapeNonASCIIJSON encodes all non-ASCII UTF-8 runes as lowercase \uXXXX
// (with UTF-16 surrogate pairs for runes > 0xFFFF) so the canonical bytes
// match Python's json.dumps(..., sort_keys=True, separators=(',', ':')).
func escapeNonASCIIJSON(raw []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(raw))
	for i := 0; i < len(raw); {
		if raw[i] < 0x80 {
			out.WriteByte(raw[i])
			i++
			continue
		}
		r, width := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && width == 1 {
			out.WriteByte(raw[i])
			i++
			continue
		}
		if r <= 0xFFFF {
			fmt.Fprintf(&out, "\\u%04x", r)
		} else {
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", r1, r2)
		}
		i += width
	}
	return out.Bytes()
}

// canonicalJSONDigest matches release/recovery_journal.py:_canonical_digest().
func canonicalJSONDigest(payload map[string]any) (string, error) {
	clean := make(map[string]any, len(payload))
	for k, v := range payload {
		if k == "_integrity" {
			continue
		}
		clean[k] = v
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(clean); err != nil {
		return "", fmt.Errorf("encode canonical json: %w", err)
	}
	compact := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	canonical := escapeNonASCIIJSON(compact)
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func marshalIndentedJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func refuseSymlinkTarget(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink target: %s", path)
	}
	return nil
}

func writeTempFileSynced(dir, pattern string, data []byte, mode os.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(mode); err != nil {
			cleanup()
			return "", err
		}
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return "", err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func syncDirectoryBestEffort(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}

// writeVerifiedJSONFile atomically writes a JSON object with embedded _integrity
// metadata and a matching .integrity.json sidecar compatible with
// release/recovery_journal.py (read_verified_json / verify_json_bytes_and_sidecar).
func writeVerifiedJSONFile(targetPath string, payload map[string]any, mode os.FileMode) error {
	if targetPath == "" {
		return fmt.Errorf("empty target path")
	}
	if payload == nil {
		return fmt.Errorf("nil JSON payload")
	}
	dir := filepath.Dir(targetPath)
	base := filepath.Base(targetPath)
	sidecarPath := integritySidecarPath(targetPath)

	if err := refuseSymlinkTarget(targetPath); err != nil {
		return err
	}
	if err := refuseSymlinkTarget(sidecarPath); err != nil {
		return err
	}

	digest, err := canonicalJSONDigest(payload)
	if err != nil {
		return err
	}
	nowUTC := time.Now().UTC().Format(time.RFC3339)

	dataObj := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		if k == "_integrity" {
			continue
		}
		dataObj[k] = v
	}
	dataObj["_integrity"] = embeddedIntegrityMeta{
		SHA256:       digest,
		WrittenAtUTC: nowUTC,
	}

	mainBytes, err := marshalIndentedJSON(dataObj)
	if err != nil {
		return fmt.Errorf("marshal state json: %w", err)
	}
	mainSum := sha256.Sum256(mainBytes)

	sidecarObj := integritySidecarPayload{
		Schema:       1,
		SHA256:       hex.EncodeToString(mainSum[:]),
		Size:         len(mainBytes),
		Target:       base,
		WrittenAtUTC: nowUTC,
	}
	sidecarBytes, err := marshalIndentedJSON(sidecarObj)
	if err != nil {
		return fmt.Errorf("marshal integrity sidecar: %w", err)
	}

	// Capture previous main file bytes for rollback if the second rename fails.
	prevMainBytes, prevErr := os.ReadFile(targetPath)
	hadPrevMain := prevErr == nil

	// Stage and fsync both temporary files before mutating either live target.
	mainTmp, err := writeTempFileSynced(dir, "."+base+".tmp-*", mainBytes, mode)
	if err != nil {
		return fmt.Errorf("stage state file: %w", err)
	}
	sidecarBase := filepath.Base(sidecarPath)
	sidecarTmp, err := writeTempFileSynced(dir, "."+sidecarBase+".tmp-*", sidecarBytes, mode)
	if err != nil {
		_ = os.Remove(mainTmp)
		return fmt.Errorf("stage integrity sidecar: %w", err)
	}

	if err := os.Rename(mainTmp, targetPath); err != nil {
		_ = os.Remove(mainTmp)
		_ = os.Remove(sidecarTmp)
		return fmt.Errorf("replace state file: %w", err)
	}

	if err := os.Rename(sidecarTmp, sidecarPath); err != nil {
		_ = os.Remove(sidecarTmp)
		// Best-effort rollback of main file so the pair is not left mismatched.
		if hadPrevMain {
			if rbTmp, rbErr := writeTempFileSynced(dir, "."+base+".rb-*", prevMainBytes, mode); rbErr == nil {
				if renameErr := os.Rename(rbTmp, targetPath); renameErr != nil {
					_ = os.Remove(rbTmp)
				}
			}
		} else {
			_ = os.Remove(targetPath)
		}
		syncDirectoryBestEffort(dir)
		return fmt.Errorf("replace integrity sidecar: %w", err)
	}

	syncDirectoryBestEffort(dir)
	return nil
}
