package handler

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"

	"nexus/internal/protocol"
)

// [SADP: MVC / Presentation Layer Separation] - Dashboard is a read-only View consuming the existing /status JSON endpoint without putting business logic in the template.

//go:embed templates/dashboard.html
var dashboardTemplateFS embed.FS

var dashboardTmpl = template.Must(template.ParseFS(dashboardTemplateFS, "templates/dashboard.html"))

type dashboardViewData struct {
	Title          string
	StatusEndpoint string
	PollIntervalMs int
}

func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	err := dashboardTmpl.Execute(&buf, dashboardViewData{
		Title:          "NEXUS Control Plane — Live Status",
		StatusEndpoint: protocol.PathStatus,
		PollIntervalMs: 2000,
	})
	if err != nil {
		if h.logger != nil {
			h.logger.Error(r.Context(), "failed to render dashboard template", "error", err.Error())
		}
		http.Error(w, "failed to render dashboard", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
