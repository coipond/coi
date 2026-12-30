package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// The build path reads the config once per command and plans the build once per
// profile, so both must stay cheap as the number of profiles grows. These
// benchmarks are the guard: `config.Load` picks up the build-step source paths
// and `planBuildAll` resolves each profile's network policy, both of which run
// before a single image is built.
//
// Run with: go test -run '^$' -bench BenchmarkBuildPerf ./internal/cli/

// seedBuildPerfConfig writes a home config plus n profiles, each with its own
// [container.build] and [network], and points HOME at it.
func seedBuildPerfConfig(b *testing.B, n int) {
	b.Helper()
	home := b.TempDir()
	b.Setenv("HOME", home)
	b.Setenv("COI_CONFIG", "")
	b.Chdir(b.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".coi", "config.toml"),
		[]byte("[network]\nmode = \"restricted\"\n[container.build]\ncommands = [\"true\"]\n"), 0o600); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < n; i++ {
		dir := filepath.Join(home, ".coi", "profiles", fmt.Sprintf("p%03d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		body := fmt.Sprintf("[container]\nimage = \"img-%d\"\n[container.build]\ncommands = [\"echo %d\"]\n"+
			"[network]\nmode = \"allowlist\"\nallowed_domains = [\"a.example.com\", \"b.example.com\"]\n", i, i)
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(body), 0o600); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildPerf(b *testing.B) {
	for _, n := range []int{1, 10, 100} {
		b.Run(fmt.Sprintf("load/%d", n), func(b *testing.B) {
			seedBuildPerfConfig(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := config.Load(); err != nil {
					b.Fatal(err)
				}
			}
		})

		b.Run(fmt.Sprintf("plan-all/%d", n), func(b *testing.B) {
			seedBuildPerfConfig(b, n)
			cfg, err := config.Load()
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				targets, _ := planBuildAll(cfg, "default")
				if len(targets) < n {
					b.Fatalf("%d profiles planned %d targets", n, len(targets))
				}
			}
		})
	}
}
