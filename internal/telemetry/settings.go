package telemetry

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// The variables of the environment (docs/telemetry.md). atoom's module reads the addresses, the exporters, the protocol, the time limits
// and the certificates, and refuses what is wrong. The libraries below it read the rest by themselves, and take a value that they cannot
// read as if there were none: a wrong sampler records every trace. So session reads those first.

const otlp = "OTEL_EXPORTER_OTLP_"

// The signals, as they are written in the names of the variables.
const (
	logs    = "LOGS"
	metrics = "METRICS"
	traces  = "TRACES"
)

// off is an environment in which OpenTelemetry is off.
func off(name string) string {
	if name == disabled {
		return "true"
	}
	return ""
}

// unset is an environment without any variable.
func unset(string) string { return "" }

func isDisabled(getenv func(string) string) bool { return strings.EqualFold(getenv(disabled), "true") }

// Asked says whether the environment names an address to send to.
func Asked(getenv func(string) string) bool {
	if isDisabled(getenv) {
		return false
	}
	return getenv(otlp+"ENDPOINT") != "" || slices.ContainsFunc([]string{logs, metrics, traces}, func(signal string) bool {
		return getenv(otlp+signal+"_ENDPOINT") != ""
	})
}

// Unanswered says whether the environment asks for something to be sent and names no address: a platform that sets the same variables in
// every program, or an operator who forgot the address.
func Unanswered(getenv func(string) string) bool {
	if isDisabled(getenv) || Asked(getenv) {
		return false
	}
	for _, name := range []string{"OTEL_LOGS_EXPORTER", "OTEL_METRICS_EXPORTER", "OTEL_TRACES_EXPORTER", otlp + "PROTOCOL", otlp + "HEADERS"} {
		if v := getenv(name); v != "" && !strings.EqualFold(v, "none") {
			return true
		}
	}
	return false
}

// sends says whether a signal has an address and is on.
func sends(getenv func(string) string, signal string) bool {
	exporter := getenv("OTEL_" + signal + "_EXPORTER")
	if strings.EqualFold(exporter, "none") || exporter == "" && signal == traces {
		return false
	}
	return getenv(otlp+"ENDPOINT") != "" || getenv(otlp+signal+"_ENDPOINT") != ""
}

// whole are the variables that hold a whole number, by the signal that uses them.
var whole = map[string][]string{
	logs:    {"OTEL_BLRP_SCHEDULE_DELAY", "OTEL_BLRP_EXPORT_TIMEOUT", "OTEL_BLRP_MAX_QUEUE_SIZE", "OTEL_BLRP_MAX_EXPORT_BATCH_SIZE"},
	metrics: {"OTEL_METRIC_EXPORT_INTERVAL", "OTEL_METRIC_EXPORT_TIMEOUT"},
	traces:  {"OTEL_BSP_SCHEDULE_DELAY", "OTEL_BSP_EXPORT_TIMEOUT", "OTEL_BSP_MAX_QUEUE_SIZE", "OTEL_BSP_MAX_EXPORT_BATCH_SIZE"},
}

// check refuses the values that the libraries would drop, for the signals that are sent. An error names the variable and never its value:
// the headers hold an API key.
func check(getenv func(string) string) error {
	for _, signal := range []string{logs, metrics, traces} {
		if !sends(getenv, signal) {
			continue
		}
		for _, name := range []string{otlp + signal + "_HEADERS", otlp + "HEADERS"} {
			if !headers(getenv(name)) {
				return errors.New("telemetry: " + name + " is a list of name=value with commas between them")
			}
		}
		for _, name := range whole[signal] {
			// 32 bits: the number becomes a time, which must not overflow.
			if v := getenv(name); v != "" {
				if n, err := strconv.ParseInt(v, 10, 32); err != nil || n <= 0 {
					return errors.New("telemetry: " + name + " is a whole number above 0; a time is in milliseconds, without a unit")
				}
			}
		}
	}
	if sends(getenv, traces) {
		return sampler(getenv)
	}
	return nil
}

func sampler(getenv func(string) string) error {
	const name, arg = "OTEL_TRACES_SAMPLER", "OTEL_TRACES_SAMPLER_ARG"
	switch strings.ToLower(strings.TrimSpace(getenv(name))) {
	case "", "always_on", "always_off", "parentbased_always_on", "parentbased_always_off":
		return nil
	case "traceidratio", "parentbased_traceidratio":
		v := strings.TrimSpace(getenv(arg))
		if v == "" {
			return nil
		}
		// Written so that NaN is refused too.
		if ratio, err := strconv.ParseFloat(v, 64); err != nil || !(ratio >= 0 && ratio <= 1) {
			return errors.New("telemetry: " + arg + " is a number from 0 to 1, with a point")
		}
		return nil
	}
	return errors.New("telemetry: " + name + " is always_on, always_off, traceidratio, or one of them with parentbased_ before it")
}

// headers says whether a list of headers can be read whole: name=value with commas between them, the values escaped as in a URL.
func headers(list string) bool {
	if strings.TrimSpace(list) == "" {
		return true
	}
	for pair := range strings.SplitSeq(list, ",") {
		name, value, found := strings.Cut(pair, "=")
		name = strings.TrimSpace(name)
		value, err := url.PathUnescape(strings.TrimSpace(value))
		if !found || err != nil || name == "" || strings.ContainsFunc(name, notInName) || strings.ContainsFunc(value, isControl) {
			return false
		}
	}
	return true
}

// notInName says whether a character has no place in the name of a header (RFC 9110 section 5.6.2).
func notInName(r rune) bool {
	return r <= ' ' || r > '~' || strings.ContainsRune(`"(),/:;<=>?@[\]{}`, r)
}

func isControl(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f }
