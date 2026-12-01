package database

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"

	"gorm.io/gorm"
)

func TestPureGoSQLiteCompatibilityAndConcurrency(t *testing.T) {
	t.Setenv("XUI_DB_JOURNAL_MODE", "")
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { _ = CloseDB() })

	var mode string
	if err := db.Raw("PRAGMA journal_mode;").Scan(&mode).Error; err != nil {
		t.Fatalf("read journal_mode: %v", err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}

	var busyTimeout int
	if err := db.Raw("PRAGMA busy_timeout;").Scan(&busyTimeout).Error; err != nil {
		t.Fatalf("read busy_timeout: %v", err)
	}
	if busyTimeout < 5000 {
		t.Fatalf("busy_timeout = %d, want >= 5000", busyTimeout)
	}

	// Verify UTF-8 remarks with country flag emoji and transaction atomicity.
	remark := "🇩🇪 VLESS-h2Flow-SelfSteal"
	txErr := db.Transaction(func(tx *gorm.DB) error {
		return tx.Create(&model.Inbound{
			UserId:         1,
			Remark:         remark,
			Enable:         true,
			Listen:         "0.0.0.0",
			Port:           10443,
			Protocol:       model.VLESS,
			Settings:       `{"clients":[]}`,
			StreamSettings: `{"network":"xhttp","security":"reality"}`,
			Tag:            "inbound-10443",
			Sniffing:       `{"enabled":true}`,
		}).Error
	})
	if txErr != nil {
		t.Fatalf("create inbound in transaction: %v", txErr)
	}

	var got model.Inbound
	if err := db.Where("tag = ?", "inbound-10443").First(&got).Error; err != nil {
		t.Fatalf("read inbound back: %v", err)
	}
	if got.Remark != remark {
		t.Fatalf("remark = %q, want %q", got.Remark, remark)
	}

	// Verify concurrent reads and writes do not trigger SQLITE_BUSY.
	const workers = 6
	const opsPerWorker = 15
	var wg sync.WaitGroup
	errCh := make(chan error, workers*opsPerWorker)
	for w := range workers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := range opsPerWorker {
				key := fmt.Sprintf("concurrent-%d-%d", workerID, i)
				if err := db.Create(&model.Setting{Key: key, Value: "ok"}).Error; err != nil {
					errCh <- fmt.Errorf("write %s: %w", key, err)
					return
				}
				var readRow model.Setting
				if err := db.Where("key = ?", key).First(&readRow).Error; err != nil {
					errCh <- fmt.Errorf("read %s: %w", key, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	backupPath := filepath.Join(t.TempDir(), "snapshot.db")
	if err := BackupSQLite(backupPath); err != nil {
		t.Fatalf("BackupSQLite: %v", err)
	}
	if err := ValidateSQLiteDB(backupPath); err != nil {
		t.Fatalf("ValidateSQLiteDB(backup): %v", err)
	}
	if err := ValidateSQLiteDB(dbPath); err != nil {
		t.Fatalf("ValidateSQLiteDB(main): %v", err)
	}
}
