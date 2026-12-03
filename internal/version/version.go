// Package version holds the build version, set by the release build with
// -ldflags "-X github.com/guettli/podide/internal/version.Version=v1.2.3".
package version

// Version is "dev" for builds outside a release.
var Version = "dev"
