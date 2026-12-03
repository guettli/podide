// Package workspace maps podide workspaces onto agent-sandbox
// SandboxClaims: a workspace is a claim podide created, labelled as such
// and annotated with its owner.
package workspace

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	extv1beta1 "sigs.k8s.io/agent-sandbox/extensions/api/v1beta1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/guettli/podide/internal/sshca"
)

const (
	// Domain prefixes podide's labels and annotations.
	Domain = "podide.sharedinbox.de"
	// LabelWorkspace marks the SandboxClaims podide manages; claims without
	// it are not workspaces, whoever owns them.
	LabelWorkspace = Domain + "/workspace"
	// AnnotationOwner names the workspace's owner: "<issuer>#<subject>" of
	// the OIDC identity that created it.
	AnnotationOwner = Domain + "/owner"
	// LabelOwnerPrincipal carries the owner's SSH principal, a label-safe
	// hash of the owner, so a user's workspaces can be listed by selector.
	LabelOwnerPrincipal = Domain + "/owner-principal"
	// LabelEnabled marks the SandboxWarmPools users may create workspaces
	// from; AnnotationDescription describes one for them.
	LabelEnabled          = Domain + "/enabled"
	AnnotationDescription = Domain + "/description"
	// EnvPrincipals is the env var that tells the workspace's sshd which
	// certificate principal to accept (its AuthorizedPrincipalsFile). The
	// SandboxTemplate must allow it: envVarsInjectionPolicy: Allowed.
	EnvPrincipals = "PODIDE_SSH_PRINCIPALS"
)

var (
	// ErrExists is returned when a workspace name is taken.
	ErrExists = errors.New("workspace name is taken")
	// ErrUnknownEnvironment is returned for a pool that does not exist or
	// is not offered.
	ErrUnknownEnvironment = errors.New("unknown environment")
)

// ErrNotFound is returned for a name that is not a podide workspace.
var ErrNotFound = errors.New("workspace not found")

// Workspace is the gateway's view of one SandboxClaim.
type Workspace struct {
	Name        string
	Owner       string
	Environment string // the SandboxWarmPool it was claimed from
	Created     time.Time
	// Ready is true when the claim's Ready condition is True and it reports
	// a Pod IP; PodIP is then where the sshd listens.
	Ready  bool
	PodIP  string
	Reason string // why it is not ready, from the Ready condition
}

// Scheme knows the core types and agent-sandbox's extension types.
func Scheme() (*runtime.Scheme, error) {
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		return nil, err
	}
	if err := extv1beta1.AddToScheme(s); err != nil {
		return nil, err
	}
	return s, nil
}

// Store reads workspaces from one namespace.
type Store struct {
	Client    client.Client
	Namespace string
}

// Get returns workspace name. A missing claim, or one podide did not
// create, is ErrNotFound.
func (s *Store) Get(ctx context.Context, name string) (*Workspace, error) {
	var c extv1beta1.SandboxClaim
	err := s.Client.Get(ctx, types.NamespacedName{Namespace: s.Namespace, Name: name}, &c)
	if apierrors.IsNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get SandboxClaim %s/%s: %w", s.Namespace, name, err)
	}
	if c.Labels[LabelWorkspace] != "true" {
		return nil, ErrNotFound
	}
	w := fromClaim(&c)
	return &w, nil
}

func fromClaim(c *extv1beta1.SandboxClaim) Workspace {
	w := Workspace{Name: c.Name, Owner: c.Annotations[AnnotationOwner], Environment: c.Spec.WarmPoolRef.Name, Created: c.CreationTimestamp.Time}
	cond := meta.FindStatusCondition(c.Status.Conditions, "Ready")
	if cond != nil && cond.Status != metav1.ConditionTrue {
		w.Reason = cond.Reason
		if cond.Message != "" {
			w.Reason += ": " + cond.Message
		}
	}
	if cond != nil && cond.Status == metav1.ConditionTrue && len(c.Status.SandboxStatus.PodIPs) > 0 {
		w.Ready = true
		w.PodIP = c.Status.SandboxStatus.PodIPs[0]
	}
	return w
}

// Environment is a SandboxWarmPool users may create workspaces from.
type Environment struct {
	Name        string
	Description string
}

// Environments lists the offered warm pools.
func (s *Store) Environments(ctx context.Context) ([]Environment, error) {
	var pools extv1beta1.SandboxWarmPoolList
	if err := s.Client.List(ctx, &pools, client.InNamespace(s.Namespace), client.MatchingLabels{LabelEnabled: "true"}); err != nil {
		return nil, fmt.Errorf("list SandboxWarmPools: %w", err)
	}
	out := make([]Environment, 0, len(pools.Items))
	for _, p := range pools.Items {
		out = append(out, Environment{Name: p.Name, Description: p.Annotations[AnnotationDescription]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// List returns owner's workspaces, oldest first.
func (s *Store) List(ctx context.Context, owner string) ([]Workspace, error) {
	var claims extv1beta1.SandboxClaimList
	if err := s.Client.List(ctx, &claims, client.InNamespace(s.Namespace),
		client.MatchingLabels{LabelWorkspace: "true", LabelOwnerPrincipal: sshca.OwnerPrincipal(owner)}); err != nil {
		return nil, fmt.Errorf("list SandboxClaims: %w", err)
	}
	out := make([]Workspace, 0, len(claims.Items))
	for i := range claims.Items {
		// The label is a hash; the annotation is the identity.
		if w := fromClaim(&claims.Items[i]); w.Owner == owner {
			out = append(out, w)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// Create claims a workspace named name from environment for owner.
func (s *Store) Create(ctx context.Context, name, environment, owner string) (*Workspace, error) {
	var pool extv1beta1.SandboxWarmPool
	err := s.Client.Get(ctx, types.NamespacedName{Namespace: s.Namespace, Name: environment}, &pool)
	if apierrors.IsNotFound(err) || (err == nil && pool.Labels[LabelEnabled] != "true") {
		return nil, ErrUnknownEnvironment
	}
	if err != nil {
		return nil, fmt.Errorf("get SandboxWarmPool %s: %w", environment, err)
	}
	principal := sshca.OwnerPrincipal(owner)
	c := &extv1beta1.SandboxClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   s.Namespace,
			Labels:      map[string]string{LabelWorkspace: "true", LabelOwnerPrincipal: principal},
			Annotations: map[string]string{AnnotationOwner: owner},
		},
		Spec: extv1beta1.SandboxClaimSpec{
			WarmPoolRef: extv1beta1.SandboxWarmPoolRef{Name: environment},
			Env:         []extv1beta1.EnvVar{{Name: EnvPrincipals, Value: principal}},
		},
	}
	if err := s.Client.Create(ctx, c); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return nil, ErrExists
		}
		return nil, fmt.Errorf("create SandboxClaim %s: %w", name, err)
	}
	w := fromClaim(c)
	return &w, nil
}

// Delete deletes workspace name; the caller has checked the owner.
func (s *Store) Delete(ctx context.Context, name string) error {
	c := &extv1beta1.SandboxClaim{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: s.Namespace}}
	err := s.Client.Delete(ctx, c)
	if apierrors.IsNotFound(err) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("delete SandboxClaim %s: %w", name, err)
	}
	return nil
}
