package console

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/agentapi"
	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/server/internal/syslog"
	"github.com/Netdoodle/homexdr/shared/api"
	"github.com/Netdoodle/homexdr/shared/version"
)

func (h *Handler) serverSettings(w http.ResponseWriter, r *http.Request, _ *store.User) {
	cfg := h.c.Cfg
	rel := h.c.Release.Status()
	out := map[string]any{
		"version": version.Version, "agent_url": cfg.AgentURL, "ca_pin": h.c.PKI.CAPin(),
		"server_names": cfg.ServerNames, "event_store": cfg.EventStore, "retention_days": h.c.Retention().Days,
		"retention_max_bytes": h.c.Retention().MaxBytes, "syslog_addr": cfg.SyslogAddr,
		"update_key": rel.UpdateKey, "agent_release": rel,
		"install_sha256": agentapi.InstallScriptSHA256(cfg.AgentURL),
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if n, err := h.c.Events.Size(ctx); err == nil {
		out["event_store_bytes"] = n
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) listTokens(w http.ResponseWriter, r *http.Request, _ *store.User) {
	toks, err := h.c.State.ListTokens(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": toks})
}

// Token defaults: a token that is never used up and never expires is a standing way in.
const (
	defaultTokenHours = 7 * 24
	maxTokenHours     = 365 * 24
)

func (h *Handler) createToken(w http.ResponseWriter, r *http.Request, u *store.User) {
	var req struct {
		Name         string   `json:"name"`
		ExpiresHours int      `json:"expires_hours"`
		MaxUses      *int     `json:"max_uses"`
		Labels       []string `json:"labels"`
		GroupID      string   `json:"group_id"`
		// Without these, a token expires after 7 days and enrolls one host.
		NeverExpires     bool `json:"never_expires"`
		UnlimitedUses    bool `json:"unlimited_uses"`
		AllowAgentLabels bool `json:"allow_agent_labels"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.GroupID != "" {
		if _, err := h.c.State.GetGroup(r.Context(), req.GroupID); err != nil {
			writeErr(w, http.StatusBadRequest, "the group does not exist")
			return
		}
	}
	var exp *time.Time
	if !req.NeverExpires {
		if req.ExpiresHours <= 0 {
			req.ExpiresHours = defaultTokenHours
		}
		if req.ExpiresHours > maxTokenHours {
			writeErr(w, http.StatusBadRequest, "expires_hours can be at most a year; use never_expires for a token that does not expire")
			return
		}
		t := time.Now().Add(time.Duration(req.ExpiresHours) * time.Hour).UTC()
		exp = &t
	}
	switch {
	case req.UnlimitedUses:
		req.MaxUses = nil
	case req.MaxUses == nil:
		one := 1
		req.MaxUses = &one
	case *req.MaxUses <= 0:
		writeErr(w, http.StatusBadRequest, "max_uses must be at least 1; use unlimited_uses for no limit")
		return
	}
	tok, err := h.c.State.CreateToken(r.Context(), req.Name, u.Username, exp, req.MaxUses, req.Labels)
	if err != nil {
		h.fail(w, err)
		return
	}
	if req.GroupID != "" {
		if err := h.c.State.SetTokenGroup(r.Context(), tok.ID, req.GroupID); err != nil {
			h.fail(w, err)
			return
		}
		tok.GroupID = req.GroupID
	}
	if req.AllowAgentLabels {
		if err := h.c.State.SetTokenAllowAgentLabels(r.Context(), tok.ID, true); err != nil {
			h.fail(w, err)
			return
		}
		tok.AllowAgentLabels = true
	}
	h.c.Audit(r.Context(), u.Username, "token.create", tok.ID, tok.Name)
	writeJSON(w, http.StatusCreated, tok)
}

func (h *Handler) deleteToken(w http.ResponseWriter, r *http.Request, u *store.User) {
	id := r.PathValue("id")
	if err := h.c.State.DeleteToken(r.Context(), id); err != nil {
		h.fail(w, err)
		return
	}
	h.c.Audit(r.Context(), u.Username, "token.delete", id, "")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) getAgentConfig(w http.ResponseWriter, r *http.Request, _ *store.User) {
	writeJSON(w, http.StatusOK, h.c.AgentConfig(r.Context()))
}

func (h *Handler) putAgentConfig(w http.ResponseWriter, r *http.Request, u *store.User) {
	var raw json.RawMessage
	if !decode(w, r, &raw) {
		return
	}
	var cfg api.AgentConfig
	var probe struct {
		Decoys  json.RawMessage `json:"decoys"`
		Sysmon  json.RawMessage `json:"sysmon"`
		Sensors struct {
			AppLog json.RawMessage `json:"applog"`
		} `json:"sensors"`
	}
	if json.Unmarshal(raw, &cfg) != nil || json.Unmarshal(raw, &probe) != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(probe.Decoys) == 0 {
		// A client that predates decoy files keeps the current decoy settings.
		cfg.Decoys = h.c.AgentConfig(r.Context()).Decoys
	}
	if len(probe.Sysmon) == 0 || string(probe.Sysmon) == "null" {
		// Likewise for a client that predates Sysmon management.
		cfg.Sysmon = h.c.AgentConfig(r.Context()).Sysmon
	}
	if len(probe.Sensors.AppLog) == 0 || string(probe.Sensors.AppLog) == "null" {
		// And for one that predates the app log.
		cfg.Sensors.AppLog = h.c.AgentConfig(r.Context()).Sensors.AppLog
	}
	saved, err := h.c.SetAgentConfig(r.Context(), cfg)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.c.Audit(r.Context(), u.Username, "agent_config.update", "", "version "+strconv.FormatInt(saved.Version, 10))
	writeJSON(w, http.StatusOK, saved)
}

func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request, _ *store.User) {
	users, err := h.c.State.ListUsers(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	if users == nil {
		users = []*store.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (h *Handler) createUser(w http.ResponseWriter, r *http.Request, u *store.User) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if !decode(w, r, &req) {
		return
	}
	nu, err := h.c.State.CreateUser(r.Context(), req.Username, req.Password, req.Role)
	if err != nil {
		if err == store.ErrConflict {
			writeErr(w, http.StatusConflict, "username is taken")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	h.c.Audit(r.Context(), u.Username, "user.create", nu.ID, nu.Username+" ("+nu.Role+")")
	writeJSON(w, http.StatusCreated, nu)
}

func (h *Handler) patchUser(w http.ResponseWriter, r *http.Request, u *store.User) {
	id := r.PathValue("id")
	var req struct {
		Role            string `json:"role"`
		Password        string `json:"password"`
		CurrentPassword string `json:"current_password"`
	}
	if !decode(w, r, &req) {
		return
	}
	isAdmin := u.Role == store.RoleAdmin
	if !isAdmin && (id != u.ID || req.Role != "") {
		writeErr(w, http.StatusForbidden, "you can only change your own password")
		return
	}
	// Your own password changes only with the current one, so a session left open (or a
	// stolen cookie) is not enough to take the account over. Counted like failed logins.
	if req.Password != "" && id == u.ID {
		key := h.passwordKey(r, u.Username)
		if !h.limiter.take(key, loginMaxFails) {
			writeErr(w, http.StatusTooManyRequests, "too many failed attempts; try again in 15 minutes")
			return
		}
		if _, err := h.c.State.Authenticate(r.Context(), u.Username, req.CurrentPassword); err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				h.limiter.success(key)
				h.fail(w, err)
				return
			}
			h.c.Audit(r.Context(), u.Username, "user.password.failed", u.ID, "wrong current password")
			writeErr(w, http.StatusForbidden, "the current password is not right")
			return
		}
		h.limiter.success(key)
	}
	nu, err := h.c.State.UpdateUser(r.Context(), id, req.Role, req.Password)
	if err != nil {
		if err == store.ErrNotFound {
			h.fail(w, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	detail := ""
	if req.Role != "" {
		detail += "role=" + req.Role + " "
	}
	if req.Password != "" {
		detail += "password changed"
	}
	h.c.Audit(r.Context(), u.Username, "user.update", nu.ID, detail)
	writeJSON(w, http.StatusOK, nu)
}

func (h *Handler) deleteUser(w http.ResponseWriter, r *http.Request, u *store.User) {
	id := r.PathValue("id")
	if id == u.ID {
		writeErr(w, http.StatusBadRequest, "you cannot delete yourself")
		return
	}
	if err := h.c.State.DeleteUser(r.Context(), id); err != nil {
		if err == store.ErrNotFound {
			h.fail(w, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	h.c.Audit(r.Context(), u.Username, "user.delete", id, "")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listAudit(w http.ResponseWriter, r *http.Request, _ *store.User) {
	entries, total, err := h.c.State.ListAudit(r.Context(), qInt(r, "limit", 100), qInt(r, "offset", 0))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "total": total})
}

func (h *Handler) integrations(w http.ResponseWriter, r *http.Request, _ *store.User) {
	s := h.c.Syslog
	writeJSON(w, http.StatusOK, map[string]any{"syslog": map[string]any{
		"listening": s.Listening.Load(), "addr": s.Addr.Load(),
		"received": s.Received.Load(), "parsed": s.Parsed.Load(), "failed": s.Failed.Load(),
		"unparsed": s.Unparsed.Load(), "server_timezone": time.Local.String(),
		"sources": s.Sources(), "parsers": syslog.Parsers(),
	}, "netflow": h.netflowStats()})
}

// putSyslogBinding binds a syslog sender to one parser, or back to auto-detection when
// parser is "".
func (h *Handler) putSyslogBinding(w http.ResponseWriter, r *http.Request, u *store.User) {
	var req struct {
		IP     string `json:"ip"`
		Parser string `json:"parser"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Parser != "" && !syslog.IsParser(req.Parser) {
		writeErr(w, http.StatusBadRequest, "unknown parser: "+req.Parser)
		return
	}
	ip, err := h.c.SetSyslogBinding(r.Context(), req.IP, req.Parser)
	if err != nil {
		h.fail(w, err)
		return
	}
	detail := "auto-detect"
	if req.Parser != "" {
		detail = req.Parser
	}
	h.c.Audit(r.Context(), u.Username, "syslog.parser.bind", ip, detail)
	writeJSON(w, http.StatusOK, map[string]string{"ip": ip, "parser": req.Parser})
}

// putSyslogZone sets the time zone a syslog sender logs in, or back to the server's own
// when timezone is "".
func (h *Handler) putSyslogZone(w http.ResponseWriter, r *http.Request, u *store.User) {
	var req struct {
		IP       string `json:"ip"`
		Timezone string `json:"timezone"`
	}
	if !decode(w, r, &req) {
		return
	}
	ip, err := h.c.SetSyslogZone(r.Context(), req.IP, req.Timezone)
	if err != nil {
		h.fail(w, err)
		return
	}
	detail := "server zone"
	if req.Timezone != "" {
		detail = req.Timezone
	}
	h.c.Audit(r.Context(), u.Username, "syslog.timezone.set", ip, detail)
	writeJSON(w, http.StatusOK, map[string]string{"ip": ip, "timezone": req.Timezone})
}
