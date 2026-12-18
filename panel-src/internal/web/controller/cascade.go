package controller

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/mhsanaei/3x-ui/v3/internal/web/service"

	"github.com/gin-gonic/gin"
)

const cascadeSmallBodyLimit = 4 * 1024

// CascadeController handles RU -> DE native cascade management endpoints under /panel/api/cascade.
type CascadeController struct {
	cascadeService *service.CascadeService
}

// NewCascadeController registers /cascade routes on the authenticated admin API group.
func NewCascadeController(g *gin.RouterGroup, observatoryFn func() []service.ObsTagSnapshot) *CascadeController {
	return NewCascadeControllerWithService(g, service.NewCascadeService(observatoryFn))
}

// NewCascadeControllerWithService constructs a CascadeController with an explicit service (used in tests).
func NewCascadeControllerWithService(g *gin.RouterGroup, svc *service.CascadeService) *CascadeController {
	a := &CascadeController{cascadeService: svc}
	a.initRouter(g)
	return a
}

func (a *CascadeController) initRouter(g *gin.RouterGroup) {
	c := g.Group("/cascade")
	c.GET("/status", a.getStatus)
	c.POST("/export-bundle", a.exportBundle)
	c.POST("/dry-run", a.dryRun)
	c.POST("/set-exit", a.setExit)
	c.POST("/update-exit", a.updateExit)
	c.POST("/mode", a.switchMode)
	c.POST("/resync", a.resync)
	c.POST("/disable", a.disable)
	c.POST("/delete", a.deleteCascade)
}

func (a *CascadeController) writeCascadeError(c *gin.Context, msg string, err error) {
	if errors.Is(err, service.ErrCascadeBusy) {
		pureJsonMsg(c, http.StatusConflict, false, err.Error())
		return
	}
	if errors.Is(err, service.ErrCascadeInvalidInput) {
		pureJsonMsg(c, http.StatusBadRequest, false, err.Error())
		return
	}
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		pureJsonMsg(c, http.StatusRequestEntityTooLarge, false, "request body exceeds maximum allowed size")
		return
	}
	jsonMsg(c, msg, err)
}

func readLimitedJSON(c *gin.Context, limit int64, dst any) error {
	reader := http.MaxBytesReader(c.Writer, c.Request.Body, limit)
	data, err := io.ReadAll(reader)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return errors.Join(service.ErrCascadeInvalidInput, err)
	}
	return nil
}

type cascadeSetExitRequest struct {
	ExitID            string          `json:"exitId"`
	Label             string          `json:"label"`
	Bundle            json.RawMessage `json:"bundle"`
	IPFamily          string          `json:"ipFamily"`
	TTPreset          string          `json:"ttPreset"`
	RoutingPreset     string          `json:"routingPreset"`
	EnableXhttp       *bool           `json:"enableXhttp"`
	EnableVision      *bool           `json:"enableVision"`
	EnableTrustTunnel *bool           `json:"enableTrustTunnel"`
	EnableHysteria2   bool            `json:"enableHysteria2"`
	EnableAmneziaWG   bool            `json:"enableAmneziaWG"`
}

type cascadeUpdateExitRequest struct {
	ExitID            string  `json:"exitId"`
	Label             *string `json:"label"`
	IPFamily          string  `json:"ipFamily"`
	RoutingPreset     string  `json:"routingPreset"`
	EnableXhttp       *bool   `json:"enableXhttp"`
	EnableVision      *bool   `json:"enableVision"`
	EnableTrustTunnel *bool   `json:"enableTrustTunnel"`
	EnableHysteria2   *bool   `json:"enableHysteria2"`
	EnableAmneziaWG   *bool   `json:"enableAmneziaWG"`
}

func extractRawBundle(raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.Join(service.ErrCascadeInvalidInput, errors.New("bundle is required"))
	}
	// Support both embedded JSON object and JSON-encoded string (from paste textarea).
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		return []byte(asString), nil
	}
	return raw, nil
}

func (a *CascadeController) getStatus(c *gin.Context) {
	st, err := a.cascadeService.GetStatus(c.Request.Context())
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.statusFailed"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, st, nil)
}

func (a *CascadeController) exportBundle(c *gin.Context) {
	var req struct {
		ConfirmActiveEntry bool `json:"confirmActiveEntry"`
	}
	if err := readLimitedJSON(c, cascadeSmallBodyLimit, &req); err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.exportFailed"), err)
		return
	}
	data, err := a.cascadeService.ExportDEBundleWithOptions(c.Request.Context(), req.ConfirmActiveEntry)
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.exportFailed"), err)
		return
	}
	c.Header("Content-Type", "application/json; charset=utf-8")
	c.Header("Content-Disposition", `attachment; filename="exit-cascade-bundle.json"`)
	c.Header("Cache-Control", "no-store, no-cache, must-revalidate")
	c.Header("Pragma", "no-cache")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(http.StatusOK, "application/json; charset=utf-8", data)
}

func (a *CascadeController) dryRun(c *gin.Context) {
	var req cascadeSetExitRequest
	if err := readLimitedJSON(c, service.CascadeMaxBundleBytes+4096, &req); err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.dryRunFailed"), err)
		return
	}
	rawBundle, err := extractRawBundle(req.Bundle)
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.dryRunFailed"), err)
		return
	}
	res, err := a.cascadeService.DryRunWithOptions(c.Request.Context(), rawBundle, service.CascadeSetExitOptions{
		ExitID:            req.ExitID,
		Label:             req.Label,
		IPFamily:          req.IPFamily,
		TTPreset:          req.TTPreset,
		RoutingPreset:     req.RoutingPreset,
		EnableXhttp:       req.EnableXhttp,
		EnableVision:      req.EnableVision,
		EnableTrustTunnel: req.EnableTrustTunnel,
		EnableHysteria2:   req.EnableHysteria2,
		EnableAmneziaWG:   req.EnableAmneziaWG,
	})
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.dryRunFailed"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, res, nil)
}

func (a *CascadeController) setExit(c *gin.Context) {
	var req cascadeSetExitRequest
	if err := readLimitedJSON(c, service.CascadeMaxBundleBytes+4096, &req); err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.applyFailed"), err)
		return
	}
	rawBundle, err := extractRawBundle(req.Bundle)
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.applyFailed"), err)
		return
	}
	st, err := a.cascadeService.SetExitWithOptions(c.Request.Context(), rawBundle, service.CascadeSetExitOptions{
		ExitID:            req.ExitID,
		Label:             req.Label,
		IPFamily:          req.IPFamily,
		TTPreset:          req.TTPreset,
		RoutingPreset:     req.RoutingPreset,
		EnableXhttp:       req.EnableXhttp,
		EnableVision:      req.EnableVision,
		EnableTrustTunnel: req.EnableTrustTunnel,
		EnableHysteria2:   req.EnableHysteria2,
		EnableAmneziaWG:   req.EnableAmneziaWG,
	})
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.applyFailed"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, st, nil)
}

func (a *CascadeController) updateExit(c *gin.Context) {
	var req cascadeUpdateExitRequest
	if err := readLimitedJSON(c, cascadeSmallBodyLimit, &req); err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.applyFailed"), err)
		return
	}
	st, err := a.cascadeService.UpdateExit(c.Request.Context(), service.CascadeUpdateExitOptions{
		ExitID:            req.ExitID,
		Label:             req.Label,
		IPFamily:          req.IPFamily,
		RoutingPreset:     req.RoutingPreset,
		EnableXhttp:       req.EnableXhttp,
		EnableVision:      req.EnableVision,
		EnableTrustTunnel: req.EnableTrustTunnel,
		EnableHysteria2:   req.EnableHysteria2,
		EnableAmneziaWG:   req.EnableAmneziaWG,
	})
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.applyFailed"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, st, nil)
}

func (a *CascadeController) switchMode(c *gin.Context) {
	var req struct {
		ExitID string `json:"exitId"`
		Mode   string `json:"mode"`
	}
	if err := readLimitedJSON(c, cascadeSmallBodyLimit, &req); err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.modeFailed"), err)
		return
	}
	st, err := a.cascadeService.SwitchModeForExit(c.Request.Context(), req.ExitID, req.Mode)
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.modeFailed"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, st, nil)
}

func (a *CascadeController) disable(c *gin.Context) {
	var req struct {
		ExitID     string `json:"exitId"`
		PurgeState bool   `json:"purgeState"`
	}
	if err := readLimitedJSON(c, cascadeSmallBodyLimit, &req); err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.disableFailed"), err)
		return
	}
	st, err := a.cascadeService.DisableForExit(c.Request.Context(), req.ExitID, req.PurgeState)
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.disableFailed"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, st, nil)
}

func (a *CascadeController) resync(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, cascadeSmallBodyLimit)
	st, err := a.cascadeService.Resync(c.Request.Context())
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.resyncFailed"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, st, nil)
}

func (a *CascadeController) deleteCascade(c *gin.Context) {
	var req struct {
		ExitID string `json:"exitId"`
	}
	if err := readLimitedJSON(c, cascadeSmallBodyLimit, &req); err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.deleteFailed"), err)
		return
	}
	st, err := a.cascadeService.DeleteForExit(c.Request.Context(), req.ExitID)
	if err != nil {
		a.writeCascadeError(c, I18nWeb(c, "pages.cascade.errors.deleteFailed"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, st, nil)
}
