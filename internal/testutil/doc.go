// Package testutil holds helpers shared by the integration-tagged tests of
// several packages. The helpers themselves are integration-tagged; this file
// keeps the package buildable in unit builds (go test names touched packages
// explicitly, which fails on a directory whose every file is excluded).
package testutil
