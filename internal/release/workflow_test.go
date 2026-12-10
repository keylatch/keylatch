package release_test

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

// GitHub skips a job without a status function in its condition when any job
// before it was skipped, however far back. A signing switch that is off skips
// its job, so every job after one has to say for itself when it runs; without
// that the release ends green and publishes nothing.
func TestReleaseJobsAfterASkippableJobSayWhenTheyRun(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			If    string    `yaml:"if"`
			Needs yaml.Node `yaml:"needs"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	status := regexp.MustCompile(`\b(always|cancelled)\(\)`)
	needs := map[string][]string{}
	for name, job := range wf.Jobs {
		if job.Needs.Kind == yaml.SequenceNode {
			for _, n := range job.Needs.Content {
				needs[name] = append(needs[name], n.Value)
			}
		} else if job.Needs.Value != "" {
			needs[name] = []string{job.Needs.Value}
		}
	}
	var afterSkippable func(name string) bool
	afterSkippable = func(name string) bool {
		for _, n := range needs[name] {
			cond := wf.Jobs[n].If
			if (cond != "" && !status.MatchString(cond)) || afterSkippable(n) {
				return true
			}
		}
		return false
	}
	checked := 0
	for name, job := range wf.Jobs {
		if !afterSkippable(name) {
			continue
		}
		checked++
		if !status.MatchString(job.If) {
			t.Errorf("%s runs after a job that a switch can skip, so it needs an if with !cancelled() and the results it waits for", name)
			continue
		}
		for _, n := range needs[name] {
			if !regexp.MustCompile(`needs\.`+regexp.QuoteMeta(n)+`\.(result|outputs)`).MatchString(job.If) && name != "provenance-subjects" {
				t.Errorf("%s does not check the result of %s", name, n)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no job runs after a skippable one; this test looks at nothing")
	}
}
