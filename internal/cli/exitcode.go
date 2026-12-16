package cli

import "errors"

// Process exit codes. 1 stays the generic failure; send uses 3 and 4 for the
// end-to-end completion result so scripts can tell them apart.
const (
	ExitOK          = 0
	ExitFailure     = 1
	ExitMismatch    = 3 // the receiver's final hash does not match the source
	ExitUnconfirmed = 4 // all data sent, but the receiver never confirmed the final hash
)

// exitError carries a specific exit code to Execute.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func withExitCode(code int, err error) error {
	if err == nil {
		return nil
	}
	return &exitError{code: code, err: err}
}

// exitCodeOf maps an error from a command to the process exit code.
func exitCodeOf(err error) int {
	if err == nil {
		return ExitOK
	}
	var e *exitError
	if errors.As(err, &e) {
		return e.code
	}
	return ExitFailure
}
