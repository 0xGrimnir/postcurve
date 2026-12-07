package check

import (
	"fmt"
	"log"
	"runtime/debug"
)

// Every check talks to servers we don't control, and parses what they send.
// A bug in a parser must cost one result, never the whole process: a panic in
// a goroutine that isn't recovered takes down everything running beside it.

// recovered logs a panic and reports whether one happened. Call it as
// `defer func() { if recovered("what", recover()) { ... } }()`.
func recovered(what string, r any) bool {
	if r == nil {
		return false
	}
	log.Printf("recovered panic in %s: %v\n%s", what, r, debug.Stack())
	return true
}

// safely runs fn, turning a panic into an error.
func safely(what string, fn func()) (err error) {
	defer func() {
		if r := recover(); recovered(what, r) {
			err = fmt.Errorf("%s failed unexpectedly", what)
		}
	}()
	fn()
	return nil
}

// Safely is safely for other packages (the API server and command-line tool).
func Safely(what string, fn func()) error { return safely(what, fn) }

// failedSection is what a section reports when its check panicked.
func failedSection(id, title string) Section {
	return Section{ID: id, Title: title, Status: "error", Summary: "This check failed unexpectedly. We've logged it.", Findings: []Finding{}}
}
