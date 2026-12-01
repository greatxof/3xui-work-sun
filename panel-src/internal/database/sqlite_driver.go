package database

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/sqlite"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const sqliteDriverName = sqlite.DriverName

func buildSQLiteDSN(dbPath, journal, sync string, txImmediate bool) string {
	params := url.Values{}
	params.Add("_pragma", "busy_timeout(10000)")
	if strings.TrimSpace(journal) != "" {
		params.Add("_pragma", fmt.Sprintf("journal_mode(%s)", journal))
	}
	if strings.TrimSpace(sync) != "" {
		params.Add("_pragma", fmt.Sprintf("synchronous(%s)", sync))
	}
	params.Add("_pragma", "foreign_keys(1)")
	if txImmediate {
		params.Set("_txlock", "immediate")
	}
	sep := "?"
	if strings.Contains(dbPath, "?") {
		sep = "&"
	}
	return dbPath + sep + params.Encode()
}

func openSQLiteGorm(dsn string, cfg *gorm.Config) (*gorm.DB, error) {
	if cfg == nil {
		cfg = &gorm.Config{Logger: logger.Discard}
	}
	return gorm.Open(sqlite.Open(dsn), cfg)
}
