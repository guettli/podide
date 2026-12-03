// Package version holds the build version, set by the release build with
// -ldflags "-X github.com/guettli/podide/internal/version.Version=1.2.3"
// (GoReleaser's .Version: the tag without its "v").
package version

// Version is "dev" for builds outside a release.
var Version = "dev"
