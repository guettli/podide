package workspace

import (
	"os"
	"testing"

	extv1beta1 "sigs.k8s.io/agent-sandbox/extensions/api/v1beta1"
	"sigs.k8s.io/yaml"
)

// TestExampleEnvironment: the example in deploy/example-environment parses
// strictly into agent-sandbox's types and passes podide's own checks.
func TestExampleEnvironment(t *testing.T) {
	var tmpl extv1beta1.SandboxTemplate
	b, err := os.ReadFile("../../deploy/example-environment/sandboxtemplate.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.UnmarshalStrict(b, &tmpl); err != nil {
		t.Fatal(err)
	}
	if err := checkTemplate(&tmpl); err != nil {
		t.Fatal(err)
	}
	// deploy/README.md patches the CA at env/2.
	if env := tmpl.Spec.PodTemplate.Spec.Containers[0].Env; len(env) < 3 || env[2].Name != "PODIDE_SSH_USER_CA" {
		t.Errorf("env[2] of the example template is not PODIDE_SSH_USER_CA: %+v", env)
	}
	var pool extv1beta1.SandboxWarmPool
	if b, err = os.ReadFile("../../deploy/example-environment/sandboxwarmpool.yaml"); err != nil {
		t.Fatal(err)
	}
	if err := yaml.UnmarshalStrict(b, &pool); err != nil {
		t.Fatal(err)
	}
	if pool.Labels[LabelEnabled] != "true" || pool.Spec.TemplateRef.Name != tmpl.Name {
		t.Errorf("pool %+v does not offer template %s", pool.ObjectMeta, tmpl.Name)
	}
	if u, f := pool.Annotations[AnnotationSSHUser], pool.Annotations[AnnotationFolder]; u == "" || !validSSHUser(u) || f == "" || !validFolder(f) {
		t.Errorf("pool ssh-user %q, folder %q", u, f)
	}
}
