package workspace

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	extv1beta1 "sigs.k8s.io/agent-sandbox/extensions/api/v1beta1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/guettli/podide/internal/sshca"
)

func claim(name string, labels, annotations map[string]string, ready metav1.ConditionStatus, ips ...string) *extv1beta1.SandboxClaim {
	c := &extv1beta1.SandboxClaim{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ws", Labels: labels, Annotations: annotations},
	}
	if ready != "" {
		c.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: ready, Reason: "PodPending", Message: "pulling image"}}
	}
	c.Status.SandboxStatus.PodIPs = ips
	return c
}

func TestStoreGet(t *testing.T) {
	scheme, err := Scheme()
	if err != nil {
		t.Fatal(err)
	}
	managed := map[string]string{LabelWorkspace: "true"}
	owner := map[string]string{AnnotationOwner: "https://idp#alice"}
	kc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		claim("ready", managed, owner, metav1.ConditionTrue, "10.0.0.5"),
		claim("starting", managed, owner, metav1.ConditionFalse),
		claim("ready-no-ip", managed, owner, metav1.ConditionTrue),
		claim("foreign", nil, owner, metav1.ConditionTrue, "10.0.0.6"),
		claim("dual", managed, owner, metav1.ConditionTrue, "fd00::5", "10.0.0.7"),
	).Build()
	s := &Store{Client: kc, Namespace: "ws"}
	ctx := context.Background()

	w, err := s.Get(ctx, "ready")
	if err != nil || !w.Ready || w.PodIP != "10.0.0.5" || w.Owner != "https://idp#alice" {
		t.Errorf("ready: %+v, %v", w, err)
	}
	w, err = s.Get(ctx, "starting")
	if err != nil || w.Ready || w.Reason != "PodPending: pulling image" {
		t.Errorf("starting: %+v, %v", w, err)
	}
	if w, err = s.Get(ctx, "ready-no-ip"); err != nil || w.Ready {
		t.Errorf("ready-no-ip: %+v, %v", w, err)
	}
	if w, err = s.Get(ctx, "dual"); err != nil || w.PodIP != "fd00::5" {
		t.Errorf("dual: %+v, %v", w, err)
	}
	for _, name := range []string{"foreign", "missing"} {
		if _, err := s.Get(ctx, name); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: err = %v, want ErrNotFound", name, err)
		}
	}
}

func pool(name string, enabled bool) *extv1beta1.SandboxWarmPool {
	p := &extv1beta1.SandboxWarmPool{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ws",
		Annotations: map[string]string{AnnotationDescription: name + " env"}}}
	if enabled {
		p.Labels = map[string]string{LabelEnabled: "true"}
	}
	return p
}

func TestStoreLifecycle(t *testing.T) {
	scheme, _ := Scheme()
	kc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pool("go", true), pool("secret", false)).Build()
	s := &Store{Client: kc, Namespace: "ws"}
	ctx := context.Background()

	envs, err := s.Environments(ctx)
	if err != nil || len(envs) != 1 || envs[0].Name != "go" || envs[0].Description != "go env" {
		t.Fatalf("environments: %+v %v", envs, err)
	}
	for _, env := range []string{"secret", "missing"} {
		if _, err := s.Create(ctx, "x", env, "alice"); !errors.Is(err, ErrUnknownEnvironment) {
			t.Errorf("create from %s: %v", env, err)
		}
	}
	w, err := s.Create(ctx, "a1", "go", "alice")
	if err != nil || w.Name != "a1" || w.Environment != "go" || w.Owner != "alice" {
		t.Fatalf("create: %+v %v", w, err)
	}
	if _, err := s.Create(ctx, "a1", "go", "bob"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := s.Create(ctx, "b1", "go", "bob"); err != nil {
		t.Fatal(err)
	}
	// The claim tells the sshd whom to admit.
	var c extv1beta1.SandboxClaim
	if err := kc.Get(ctx, types.NamespacedName{Namespace: "ws", Name: "a1"}, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Spec.Env) != 1 || c.Spec.Env[0].Name != EnvPrincipals || c.Spec.Env[0].Value != sshca.OwnerPrincipal("alice") {
		t.Errorf("env = %+v", c.Spec.Env)
	}
	list, err := s.List(ctx, "alice")
	if err != nil || len(list) != 1 || list[0].Name != "a1" {
		t.Fatalf("list alice: %+v %v", list, err)
	}
	if err := s.Delete(ctx, "a1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "a1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if list, _ := s.List(ctx, "alice"); len(list) != 0 {
		t.Errorf("after delete: %+v", list)
	}
}
