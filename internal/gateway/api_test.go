package gateway

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	extv1beta1 "sigs.k8s.io/agent-sandbox/extensions/api/v1beta1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/guettli/podide/internal/client"
	"github.com/guettli/podide/internal/workspace"
)

func newAPIGateway(t *testing.T) string {
	t.Helper()
	scheme, _ := workspace.Scheme()
	pool := &extv1beta1.SandboxWarmPool{
		ObjectMeta: metav1.ObjectMeta{Name: "go", Namespace: "ws", Labels: map[string]string{workspace.LabelEnabled: "true"}},
	}
	pool.Spec.TemplateRef.Name = "go"
	tmpl := &extv1beta1.SandboxTemplate{ObjectMeta: metav1.ObjectMeta{Name: "go", Namespace: "ws"}}
	tmpl.Spec.EnvVarsInjectionPolicy = extv1beta1.EnvVarsInjectionPolicyAllowed
	tmpl.Spec.PodTemplate.Spec.Containers = []corev1.Container{{Name: "main", Image: "img"}}
	kc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pool, tmpl).Build()
	store := &workspace.Store{Client: kc, Namespace: "ws"}
	g := New(Config{
		Auth:          writeTokens(t, HashToken("alice-token")+" alice", HashToken("bob-token")+" bob"),
		Workspaces:    store,
		Manager:       store,
		MaxWorkspaces: 2,
	})
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return srv.URL
}

func apiFor(t *testing.T, server, token string) *client.API {
	t.Helper()
	a, err := client.NewAPI(server, tokenFile(t, token))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestWorkspaceAPI(t *testing.T) {
	server := newAPIGateway(t)
	ctx := context.Background()
	alice, bob := apiFor(t, server, "alice-token"), apiFor(t, server, "bob-token")

	envs, err := alice.Environments(ctx)
	if err != nil || len(envs) != 1 || envs[0].Name != "go" {
		t.Fatalf("environments: %+v %v", envs, err)
	}
	if _, err := alice.Create(ctx, "mine", "go"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Create(ctx, "mine", "go"); err == nil || !strings.Contains(err.Error(), "already have") {
		t.Errorf("own name twice: %v", err)
	}
	w, err := alice.Create(ctx, "", "go")
	if err != nil || !strings.HasPrefix(w.Name, "ws-") {
		t.Fatalf("create generated: %+v %v", w, err)
	}
	if _, err := alice.Create(ctx, "third", "go"); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("over the limit: %v", err)
	}
	// Names are per owner: bob can have "mine", too.
	if _, err := bob.Create(ctx, "mine", "go"); err != nil {
		t.Errorf("bob's mine: %v", err)
	}
	for _, bad := range []string{"Bad", "a--b", "-a", "1abc", strings.Repeat("a", 41), "a/b"} {
		if _, err := bob.Create(ctx, bad, "go"); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	if _, err := bob.Create(ctx, "b", "nope"); err == nil || !strings.Contains(err.Error(), "unknown environment") {
		t.Errorf("unknown environment: %v", err)
	}
	list, err := alice.Workspaces(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("alice list: %+v %v", list, err)
	}
	if list, _ := bob.Workspaces(ctx); len(list) != 1 || list[0].Name != "mine" {
		t.Errorf("bob sees %+v", list)
	}
	if err := bob.Delete(ctx, w.Name); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("bob deleted alice's workspace: %v", err)
	}
	if err := alice.Delete(ctx, "mine"); err != nil {
		t.Fatal(err)
	}
	if list, _ := alice.Workspaces(ctx); len(list) != 1 {
		t.Errorf("after delete: %+v", list)
	}
	if list, _ := bob.Workspaces(ctx); len(list) != 1 {
		t.Errorf("alice's delete touched bob's: %+v", list)
	}
	if _, err := apiFor(t, server, "nobody").Workspaces(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("no valid token: %v", err)
	}
}

func TestWorkspaceLimitHoldsUnderParallelCreates(t *testing.T) {
	server := newAPIGateway(t)
	ctx := context.Background()
	alice := apiFor(t, server, "alice-token")
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = alice.Create(ctx, "", "go")
		}()
	}
	wg.Wait()
	list, err := alice.Workspaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("alice has %d workspaces, limit is 2", len(list))
	}
}
