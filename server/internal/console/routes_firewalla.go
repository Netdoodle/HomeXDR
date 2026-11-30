package console

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Netdoodle/homexdr/server/internal/firewalla"
	"github.com/Netdoodle/homexdr/server/internal/store"
)

func (h *Handler) getFirewallaSettings(w http.ResponseWriter, r *http.Request, _ *store.User) {
	writeJSON(w, http.StatusOK, h.c.Firewalla.View())
}

func (h *Handler) putFirewallaSettings(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in firewalla.Input
	if !decode(w, r, &in) {
		return
	}
	v, err := h.c.Firewalla.Save(r.Context(), in)
	if h.firewallaFail(w, err) {
		return
	}
	details := "off"
	if v.Enabled {
		details = "on, " + v.URL
	}
	h.c.Audit(r.Context(), u.Username, "settings.firewalla", "", details)
	writeJSON(w, http.StatusOK, v)
}

func (h *Handler) testFirewallaSettings(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in firewalla.Input
	if !decode(w, r, &in) {
		return
	}
	// A test sends the token to the given address, so it is recorded like a change.
	h.c.Audit(r.Context(), u.Username, "settings.firewalla.test", "", strings.TrimSpace(in.URL))
	res, err := h.c.Firewalla.Test(r.Context(), in)
	if h.firewallaFail(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) firewallaFail(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var ie *firewalla.InputError
	if errors.As(err, &ie) {
		writeErr(w, http.StatusBadRequest, ie.Msg)
		return true
	}
	h.fail(w, err)
	return true
}
