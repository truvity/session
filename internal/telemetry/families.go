package telemetry

// Family is one metric of session: its name on /metrics, which is its name at the collector too.
type Family struct {
	Name, Help string
	Gauge      bool
}

// Families are the metrics of `session serve`. The series of each come from sites.Table.Samples; a test holds the two together.
func Families() []Family {
	return []Family{
		{Name: "session_checks_total", Help: "Checks by outcome and reason."},
		{Name: "session_login_required_total", Help: "Browser requests answered login_required, by cause."},
		{Name: "session_audit_dropped_total", Help: "Security-audit events that the transport refused."},
		{Name: "session_idle_refresh_failed_total", Help: "Writes of a session's last use that failed."},
		{Name: "session_exchange_cache_write_failed_total", Help: "Exchanged tokens that could not be cached."},
		{Name: "session_logout_revocation_failed_total", Help: "Refresh tokens that a logout could not revoke."},
		{Name: "session_logout_skipped_late_total", Help: "Sessions that a late logout by subject left alone."},
		{Name: "session_logout_iat_ahead_total", Help: "Logout tokens whose iat was in the future."},
		{Name: "session_logout_unfinished_total", Help: "Logouts, sent by the issuer or asked at /_session/logout, that were given up before the sessions had ended."},
		{Name: "session_site_up", Help: "Whether the site is served.", Gauge: true},
		{Name: "session_move_unfinished", Help: "Whether the installation runs in a stage of a move.", Gauge: true},
		{Name: "session_items_skipped_total", Help: "Items of a site's store that a block skipped."},
		{Name: "session_site_inflight_refused_total", Help: "Checks that the site's cap refused."},
		{Name: "session_site_unavailable_total", Help: "Requests for a site that is not served."},
		{Name: "session_no_site_total", Help: "Requests for a host that no site has."},

		{Name: "session_check_duration_buckets_total", Help: "Checks that took at most le seconds, by outcome."},
		{Name: "session_signins_started_total", Help: "Browsers sent to an issuer to sign in."},
		{Name: "session_signins_total", Help: "Ends of a sign-in by outcome and reason."},
		{Name: "session_exchanges_total", Help: "Token exchanges at an issuer by outcome."},
		{Name: "session_exchange_refused_total", Help: "Token exchanges that an issuer refused, by the code of its answer."},
		{Name: "session_refreshes_total", Help: "Refreshes at an issuer by outcome; ended is a session that the issuer ended."},
		{Name: "session_ring_last_generation_end_timestamp_seconds", Help: "When the last pair of a signing ring ends, 0 without one.", Gauge: true},
		{Name: "session_pair_open_refused_total", Help: "Signing pairs that the root key refused to open, by kind."},
		{Name: "session_audit_disconnected", Help: "Whether the connection to NATS for the audit records is not up.", Gauge: true},
	}
}
