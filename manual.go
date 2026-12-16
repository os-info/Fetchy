// Package fetchy holds the files embedded from the repository root. Go's
// embed cannot reach above a package's folder, so the built-in manual
// (fetchy docs, internal/docs) is embedded here, where README.md and docs/
// are both in reach. The Markdown files stay the only copies.
package fetchy

import "embed"

// Manual is the English user documentation built into the binary: the
// README and the guides an operator or customer needs offline.
//
//go:embed README.md docs/USAGE.md docs/HOWTO-keys.md docs/HOWTO-relay.md docs/tuning.md
var Manual embed.FS
