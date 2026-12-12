package common

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/theairblow/turnable/pkg/flags"
)

var (
	mu    sync.RWMutex         // Logging handler change mutex
	level = new(slog.LevelVar) // Current log level
)

// init registers the log level flag, initializes slog and defaults to using a pretty-print logging handler
func init() {
	flags.Register(flags.Def{
		Key:         "logging.min_level",
		Kind:        flags.KindString,
		Default:     "info",
		Description: "minimum log level: debug, info, warn or error",
		Validate:    func(v string) error { _, err := parseLogLevel(v); return err },
		Apply: func(v string) {
			if l, err := parseLogLevel(v); err == nil {
				level.Set(l)
			}
		},
	})

	defaultHandler := NewPrettyHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	SetLogHandler(defaultHandler)
}

// ANSI color string
const (
	colorReset  = "\x1b[0m"  // reset all attributes
	colorDim    = "\x1b[2m"  // dim text
	colorGray   = "\x1b[90m" // gray text
	colorRed    = "\x1b[31m" // red text
	colorGreen  = "\x1b[32m" // green text
	colorYellow = "\x1b[33m" // yellow text
	colorCyan   = "\x1b[36m" // cyan text
)

// PrettyHandler represents a pretty-print logging handler
type PrettyHandler struct {
	w      io.Writer    // output
	level  slog.Leveler // minimum level
	attrs  []slog.Attr  // attributes added with WithAttrs
	groups []string     // groups added with WithGroup
	mu     *sync.Mutex  // serializes writes, shared with derived handlers
}

// NewPrettyHandler creates a colored log handler writing to out
func NewPrettyHandler(w io.Writer, opts *slog.HandlerOptions) slog.Handler {
	var leveler slog.Leveler = slog.LevelInfo
	if opts != nil && opts.Level != nil {
		leveler = opts.Level
	}
	return &PrettyHandler{
		w:     w,
		level: leveler,
		mu:    &sync.Mutex{},
	}
}

// Enabled checks whether the specified log level is enabled
func (h *PrettyHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

// Handle performs pretty-print logging of the provided slog record
func (h *PrettyHandler) Handle(_ context.Context, r slog.Record) error {
	if !h.Enabled(context.Background(), r.Level) {
		return nil
	}

	ts := r.Time
	if ts.IsZero() {
		ts = time.Now()
	}

	levelText, levelColor := levelStyle(r.Level)
	var b strings.Builder
	b.WriteString(colorGray)
	b.WriteString(ts.Format("2006-01-02 15:04:05.000"))
	b.WriteString(colorReset)
	b.WriteByte(' ')
	b.WriteString(levelColor)
	b.WriteByte('[')
	b.WriteString(levelText)
	b.WriteByte(']')
	b.WriteString(colorReset)
	b.WriteByte(' ')
	b.WriteString(r.Message)

	attrs := make([]slog.Attr, 0, len(h.attrs)+r.NumAttrs())
	attrs = append(attrs, h.attrs...)
	r.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, a)
		return true
	})

	for _, a := range attrs {
		h.appendAttr(&b, h.groups, a)
	}
	b.WriteByte('\n')

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.w, b.String())
	return err
}

// WithAttrs adds additional attributes to all records logged via this handler
func (h *PrettyHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cloned := *h
	cloned.attrs = append(append([]slog.Attr{}, h.attrs...), attrs...)
	return &cloned
}

// WithGroup adds additional groups to all records logged via this handler
func (h *PrettyHandler) WithGroup(name string) slog.Handler {
	cloned := *h
	if strings.TrimSpace(name) != "" {
		cloned.groups = append(append([]string{}, h.groups...), name)
	}
	return &cloned
}

// appendAttr pretty-prints an attribute in to the given string builder
func (h *PrettyHandler) appendAttr(b *strings.Builder, groups []string, attr slog.Attr) {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return
	}

	if attr.Value.Kind() == slog.KindGroup {
		nextGroups := groups
		if attr.Key != "" {
			nextGroups = append(append([]string{}, groups...), attr.Key)
		}
		for _, nested := range attr.Value.Group() {
			h.appendAttr(b, nextGroups, nested)
		}
		return
	}

	keyParts := append(append([]string{}, groups...), attr.Key)
	key := strings.Join(keyParts, ".")
	if key == "" {
		return
	}

	b.WriteByte(' ')
	b.WriteString(colorDim)
	b.WriteString(key)
	b.WriteString(colorReset)
	b.WriteByte('=')
	b.WriteString(formatValue(attr.Value))
}

// formatValue pretty-prints the given slog value
func formatValue(v slog.Value) string {
	switch v.Kind() {
	case slog.KindString:
		s := v.String()
		if strings.ContainsAny(s, " \t\n\r") {
			return strconv.Quote(s)
		}
		return s
	case slog.KindTime:
		return v.Time().Format(time.RFC3339Nano)
	default:
		return fmt.Sprintf("%v", v.Any())
	}
}

// levelStyle provides the pretty-print style the given slog level
func levelStyle(level slog.Level) (string, string) {
	switch {
	case level <= slog.LevelDebug:
		return "DEBUG", colorCyan
	case level < slog.LevelWarn:
		return "INFO", colorGreen
	case level < slog.LevelError:
		return "WARN", colorYellow
	default:
		return "ERROR", colorRed
	}
}

// SetLogHandler sets the current slog handler
func SetLogHandler(h slog.Handler) {
	mu.Lock()
	defer mu.Unlock()
	slog.SetDefault(slog.New(h))
}

// parseLogLevel converts a level name to its slog level
func parseLogLevel(name string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid log level %q (use debug, info, warn or error)", name)
	}
}
