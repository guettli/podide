package workspace

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	sandboxv1beta1 "sigs.k8s.io/agent-sandbox/api/v1beta1"
	extv1beta1 "sigs.k8s.io/agent-sandbox/extensions/api/v1beta1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/guettli/podide/internal/sshca"
)

func claim(owner, name string, ready metav1.ConditionStatus, ips ...string) *extv1beta1.SandboxClaim {
	c := &extv1beta1.SandboxClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name: ClaimName(owner, name), Namespace: "ws",
			Labels:      map[string]string{LabelWorkspace: "true", LabelName: name, LabelOwnerPrincipal: sshca.OwnerPrincipal(owner)},
			Annotations: map[string]string{AnnotationOwner: owner},
		},
	}
	if ready != "" {
		c.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: ready, Reason: "PodPending", Message: "pulling image"}}
	}
	c.Status.SandboxStatus.PodIPs = ips
	return c
}

func newStore(t *testing.T, objs ...client.Object) (*Store, client.Client) {
	t.Helper()
	scheme, err := Scheme()
	if err != nil {
		t.Fatal(err)
	}
	kc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	return &Store{Client: kc, Namespace: "ws"}, kc
}

func TestStoreGet(t *testing.T) {
	foreign := claim("alice", "foreign", metav1.ConditionTrue, "10.0.0.6")
	delete(foreign.Labels, LabelWorkspace)
	s, _ := newStore(t,
		claim("alice", "ready", metav1.ConditionTrue, "10.0.0.5"),
		claim("alice", "starting", metav1.ConditionFalse),
		claim("alice", "ready-no-ip", metav1.ConditionTrue),
		claim("alice", "dual", metav1.ConditionTrue, "fd00::5", "10.0.0.7"),
		foreign,
	)
	ctx := context.Background()
	w, err := s.Get(ctx, "alice", "ready")
	if err != nil || !w.Ready || w.PodIP != "10.0.0.5" || w.Owner != "alice" || w.Name != "ready" {
		t.Errorf("ready: %+v, %v", w, err)
	}
	w, err = s.Get(ctx, "alice", "starting")
	if err != nil || w.Ready || w.Reason != "PodPending: pulling image" {
		t.Errorf("starting: %+v, %v", w, err)
	}
	if w, err = s.Get(ctx, "alice", "ready-no-ip"); err != nil || w.Ready {
		t.Errorf("ready-no-ip: %+v, %v", w, err)
	}
	if w, err = s.Get(ctx, "alice", "dual"); err != nil || w.PodIP != "fd00::5" {
		t.Errorf("dual: %+v, %v", w, err)
	}
	for _, tc := range []struct{ owner, name string }{
		{"alice", "foreign"}, {"alice", "missing"}, {"bob", "ready"}, {"", "ready"}, {"alice", "Bad/Name"},
	} {
		if _, err := s.Get(ctx, tc.owner, tc.name); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s/%s: err = %v, want ErrNotFound", tc.owner, tc.name, err)
		}
	}
}

func TestClaimNameIsPerOwner(t *testing.T) {
	a, b := ClaimName("alice", "dev"), ClaimName("bob", "dev")
	if a == b || len(a) != len("dev")+17 {
		t.Errorf("claim names %q %q", a, b)
	}
	if long := ClaimName("alice", "a234567890123456789012345678901234567890"); len(long) > 63 {
		t.Errorf("claim name too long: %d", len(long))
	}
}

func pool(name, template string, enabled bool) *extv1beta1.SandboxWarmPool {
	p := &extv1beta1.SandboxWarmPool{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ws",
		Annotations: map[string]string{AnnotationDescription: name + " env"}}}
	p.Spec.TemplateRef.Name = template
	if enabled {
		p.Labels = map[string]string{LabelEnabled: "true"}
	}
	return p
}

func template(name string, policy extv1beta1.EnvVarsInjectionPolicy, c corev1.Container) *extv1beta1.SandboxTemplate {
	t := &extv1beta1.SandboxTemplate{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ws"}}
	t.Spec.EnvVarsInjectionPolicy = policy
	t.Spec.PodTemplate = sandboxv1beta1.PodTemplate{Spec: corev1.PodSpec{Containers: []corev1.Container{c}}}
	return t
}

func TestStoreLifecycle(t *testing.T) {
	main := corev1.Container{Name: "main", Image: "img"}
	withEnvFrom := main
	withEnvFrom.EnvFrom = []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "s"}}}}
	s, kc := newStore(t,
		pool("go", "go", true), template("go", extv1beta1.EnvVarsInjectionPolicyAllowed, main),
		pool("secret", "go", false),
		pool("strict", "strict", true), template("strict", "", main),
		pool("envfrom", "envfrom", true), template("envfrom", extv1beta1.EnvVarsInjectionPolicyAllowed, withEnvFrom),
		pool("override", "override", true), template("override", extv1beta1.EnvVarsInjectionPolicyOverrides, withEnvFrom),
		pool("orphan", "missing", true),
	)
	ctx := context.Background()

	envs, err := s.Environments(ctx)
	if err != nil || len(envs) != 5 || envs[0].Name != "envfrom" {
		t.Fatalf("environments: %+v %v", envs, err)
	}
	for _, env := range []string{"secret", "missing", "", "a/b"} {
		if _, err := s.Create(ctx, "x", env, "alice"); !errors.Is(err, ErrUnknownEnvironment) {
			t.Errorf("create from %q: %v", env, err)
		}
	}
	for _, env := range []string{"strict", "envfrom", "orphan"} {
		if _, err := s.Create(ctx, "x", env, "alice"); !errors.Is(err, ErrEnvironmentUnusable) {
			t.Errorf("create from %s: %v", env, err)
		}
	}
	if _, err := s.Create(ctx, "o", "override", "alice"); err != nil {
		t.Errorf("Overrides with envFrom: %v", err)
	}
	w, err := s.Create(ctx, "dev", "go", "alice")
	if err != nil || w.Name != "dev" || w.Environment != "go" || w.Owner != "alice" {
		t.Fatalf("create: %+v %v", w, err)
	}
	if _, err := s.Create(ctx, "dev", "go", "alice"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	// Names are per owner.
	if _, err := s.Create(ctx, "dev", "go", "bob"); err != nil {
		t.Fatalf("bob's dev: %v", err)
	}
	var c extv1beta1.SandboxClaim
	if err := kc.Get(ctx, types.NamespacedName{Namespace: "ws", Name: ClaimName("alice", "dev")}, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Spec.Env) != 1 || c.Spec.Env[0].Name != EnvPrincipals || c.Spec.Env[0].Value != sshca.OwnerPrincipal("alice") {
		t.Errorf("env = %+v", c.Spec.Env)
	}
	list, err := s.List(ctx, "alice")
	if err != nil || len(list) != 2 {
		t.Fatalf("list alice: %+v %v", list, err)
	}
	got, err := s.Get(ctx, "alice", "dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, got); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, got); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if list, _ := s.List(ctx, "bob"); len(list) != 1 || list[0].Name != "dev" {
		t.Errorf("bob's workspace after alice's delete: %+v", list)
	}
}

func TestListIgnoresForgedLabel(t *testing.T) {
	forged := claim("mallory", "x", metav1.ConditionTrue, "10.0.0.9")
	forged.Labels[LabelOwnerPrincipal] = sshca.OwnerPrincipal("alice")
	s, _ := newStore(t, forged)
	if list, err := s.List(context.Background(), "alice"); err != nil || len(list) != 0 {
		t.Fatalf("list = %+v, %v", list, err)
	}
}

// TestDeleteSendsPreconditions: the UID precondition (only the claim that
// was read) and foreground propagation reach the API server, which
// enforces them; the fake client does not.
func TestDeleteSendsPreconditions(t *testing.T) {
	scheme, _ := Scheme()
	var opts client.DeleteOptions
	kc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(claim("alice", "dev", metav1.ConditionTrue)).
		WithInterceptorFuncs(interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, o ...client.DeleteOption) error {
			opts.ApplyOptions(o)
			return c.Delete(ctx, obj, o...)
		}}).Build()
	s := &Store{Client: kc, Namespace: "ws"}
	w, err := s.Get(context.Background(), "alice", "dev")
	if err != nil {
		t.Fatal(err)
	}
	w.UID = "uid-1"
	if err := s.Delete(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if opts.Preconditions == nil || opts.Preconditions.UID == nil || *opts.Preconditions.UID != "uid-1" {
		t.Errorf("preconditions = %+v", opts.Preconditions)
	}
	if opts.PropagationPolicy == nil || *opts.PropagationPolicy != metav1.DeletePropagationForeground {
		t.Errorf("propagation = %v", opts.PropagationPolicy)
	}
}

func TestEnvironmentUserAndFolder(t *testing.T) {
	main := corev1.Container{Name: "main", Image: "img"}
	good := pool("good", "t", true)
	good.Annotations = map[string]string{AnnotationSSHUser: "vscode", AnnotationFolder: "/home/vscode/src"}
	badUser := pool("bad-user", "t", true)
	badUser.Annotations = map[string]string{AnnotationSSHUser: "root;rm"}
	badFolder := pool("bad-folder", "t", true)
	badFolder.Annotations = map[string]string{AnnotationFolder: "/home/../etc"}
	s, kc := newStore(t, good, badUser, badFolder, template("t", extv1beta1.EnvVarsInjectionPolicyAllowed, main))
	ctx := context.Background()

	envs, err := s.Environments(ctx)
	if err != nil || len(envs) != 3 {
		t.Fatalf("environments: %+v %v", envs, err)
	}
	byName := map[string]Environment{}
	for _, e := range envs {
		byName[e.Name] = e
	}
	if e := byName["good"]; e.SSHUser != "vscode" || e.Folder != "/home/vscode/src" {
		t.Errorf("good: %+v", e)
	}
	if e := byName["bad-user"]; e.SSHUser != "" {
		t.Errorf("invalid user shown: %+v", e)
	}
	if e := byName["bad-folder"]; e.Folder != "" {
		t.Errorf("invalid folder shown: %+v", e)
	}
	for _, env := range []string{"bad-user", "bad-folder"} {
		if _, err := s.Create(ctx, "x", env, "alice"); !errors.Is(err, ErrEnvironmentUnusable) {
			t.Errorf("create from %s: %v", env, err)
		}
	}
	w, err := s.Create(ctx, "dev", "good", "alice")
	if err != nil || w.SSHUser != "vscode" || w.Folder != "/home/vscode/src" {
		t.Fatalf("create: %+v %v", w, err)
	}
	// The workspace keeps them when the pool changes.
	good.Annotations[AnnotationSSHUser] = "other"
	if err := kc.Update(ctx, good); err != nil {
		t.Fatal(err)
	}
	if w, err := s.Get(ctx, "alice", "dev"); err != nil || w.SSHUser != "vscode" || w.Folder != "/home/vscode/src" {
		t.Errorf("get: %+v %v", w, err)
	}
	// A tampered claim annotation is dropped, not passed on.
	var c extv1beta1.SandboxClaim
	if err := kc.Get(ctx, types.NamespacedName{Namespace: "ws", Name: ClaimName("alice", "dev")}, &c); err != nil {
		t.Fatal(err)
	}
	c.Annotations[AnnotationFolder] = "/x\nProxyCommand evil"
	if err := kc.Update(ctx, &c); err != nil {
		t.Fatal(err)
	}
	if w, err := s.Get(ctx, "alice", "dev"); err != nil || w.Folder != "" {
		t.Errorf("tampered folder: %+v %v", w, err)
	}
}

func TestValidFolder(t *testing.T) {
	for f, want := range map[string]bool{
		"": true, "/": true, "/home/vscode": true, "/workspaces/my.repo": true, "/a/b_c/d-e": true,
		"home": false, "/home/": false, "//x": false, "/home/../etc": false, "/.ssh": false, "/a b": false,
		"/a\n": false, "/ä": false,
	} {
		if got := validFolder(f); got != want {
			t.Errorf("validFolder(%q) = %v, want %v", f, got, want)
		}
	}
	for u, want := range map[string]bool{"": true, "vscode": true, "_x": true, "Root": false, "a b": false, "1x": false} {
		if got := validSSHUser(u); got != want {
			t.Errorf("validSSHUser(%q) = %v, want %v", u, got, want)
		}
	}
}
