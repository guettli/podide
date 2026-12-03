package workspace

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	extv1beta1 "sigs.k8s.io/agent-sandbox/extensions/api/v1beta1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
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
