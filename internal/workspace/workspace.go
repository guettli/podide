// Package workspace maps podide workspaces onto agent-sandbox
// SandboxClaims: a workspace is a claim podide created, labelled as such
// and annotated with its owner.
package workspace

import (
	"context"
	"errors"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	extv1beta1 "sigs.k8s.io/agent-sandbox/extensions/api/v1beta1"
	"sigs.k8s.io/controller-runtime/pkg/client"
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
)

// ErrNotFound is returned for a name that is not a podide workspace.
var ErrNotFound = errors.New("workspace not found")

// Workspace is the gateway's view of one SandboxClaim.
type Workspace struct {
	Name  string
	Owner string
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
	w := Workspace{Name: c.Name, Owner: c.Annotations[AnnotationOwner]}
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
