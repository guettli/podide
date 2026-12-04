// Package workspace maps podide workspaces onto agent-sandbox
// SandboxClaims. Workspace names are per owner: the claim is named
// <name>-<owner hash>, so users cannot take or probe each other's names,
// and the gateway always looks a workspace up by (owner, name).
package workspace

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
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
	// LabelName is the workspace's name as its owner sees it.
	LabelName = Domain + "/name"
	// AnnotationOwner names the workspace's owner: "<issuer>#<subject>" of
	// the OIDC identity that created it. It is what access checks use.
	AnnotationOwner = Domain + "/owner"
	// LabelOwnerPrincipal carries the owner's SSH principal, a label-safe
	// hash of the owner, so a user's workspaces can be listed by selector.
	LabelOwnerPrincipal = Domain + "/owner-principal"
	// LabelEnabled marks the SandboxWarmPools users may create workspaces
	// from; AnnotationDescription describes one for them.
	LabelEnabled          = Domain + "/enabled"
	AnnotationDescription = Domain + "/description"
	// AnnotationSSHUser is the login user of the environment's image
	// (e.g. vscode), AnnotationFolder the folder an IDE opens. Both are
	// set on the SandboxWarmPool and copied to each claim made from it,
	// so a workspace keeps them when the pool changes.
	AnnotationSSHUser = Domain + "/ssh-user"
	AnnotationFolder  = Domain + "/folder"
	// EnvPrincipals tells the workspace's sshd which certificate principal
	// to accept (its AuthorizedPrincipalsFile).
	EnvPrincipals = "PODIDE_SSH_PRINCIPALS"
)

var (
	// ErrNotFound is returned for a name that is not one of the owner's
	// workspaces.
	ErrNotFound = errors.New("workspace not found")
	// ErrExists is returned when the owner already has a workspace of that
	// name (possibly one still being deleted).
	ErrExists = errors.New("workspace name is taken")
	// ErrChanged is returned when the workspace was replaced between
	// reading and deleting it.
	ErrChanged = errors.New("workspace changed meanwhile")
	// ErrUnknownEnvironment is returned for a pool that does not exist or
	// is not offered.
	ErrUnknownEnvironment = errors.New("unknown environment")
	// ErrEnvironmentUnusable is returned for an offered pool whose template
	// would reject the workspace (see checkTemplate).
	ErrEnvironmentUnusable = errors.New("environment is not set up for podide")
)

// nameRE: a DNS label that starts with a letter (it becomes part of
// Service names), short enough for the suffix and the names agent-sandbox
// derives, without "--" (the ssh alias separator).
var nameRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,38}[a-z0-9])?$`)

// ValidName reports whether n can name a workspace.
func ValidName(n string) bool { return nameRE.MatchString(n) && !strings.Contains(n, "--") }

// sshUserRE is a portable Unix user name; folderRE an absolute path of
// plain segments. Both end up in ssh and VS Code remote URIs.
var (
	sshUserRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	folderRE  = regexp.MustCompile(`^(/[A-Za-z0-9_][A-Za-z0-9._-]{0,62}){1,16}$|^/$`)
)

// validSSHUser and validFolder accept "" (not set).
func validSSHUser(u string) bool { return u == "" || sshUserRE.MatchString(u) }
func validFolder(f string) bool  { return f == "" || folderRE.MatchString(f) }

var dnsNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// ClaimName is the SandboxClaim of owner's workspace name.
func ClaimName(owner, name string) string {
	// 16 hex digits (64 bits): owners do not collide; 40+1+16 = 57 <= 63.
	return name + "-" + strings.TrimPrefix(sshca.OwnerPrincipal(owner), "podide-")[:16]
}

// Workspace is the gateway's view of one SandboxClaim.
type Workspace struct {
	Name        string // as the owner sees it
	ClaimName   string
	UID         types.UID
	Owner       string
	Environment string // the SandboxWarmPool it was claimed from
	Created     time.Time
	// Deleting is true once deletion started; the name stays taken until
	// its pod and volumes are gone.
	Deleting bool
	// Ready is true when the claim's Ready condition is True and it reports
	// a Pod IP; PodIP is then where the sshd listens.
	Ready  bool
	PodIP  string
	Reason string // why it is not ready, from the Ready condition
	// SSHUser and Folder come from the environment; "" if it sets none.
	SSHUser string
	Folder  string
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

// Store keeps workspaces in one namespace.
type Store struct {
	Client    client.Client
	Namespace string
}

// Get returns owner's workspace name. Anything else (missing, not
// podide's, another owner's) is ErrNotFound.
func (s *Store) Get(ctx context.Context, owner, name string) (*Workspace, error) {
	if !ValidName(name) || owner == "" {
		return nil, ErrNotFound
	}
	var c extv1beta1.SandboxClaim
	err := s.Client.Get(ctx, types.NamespacedName{Namespace: s.Namespace, Name: ClaimName(owner, name)}, &c)
	if apierrors.IsNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get SandboxClaim %s/%s: %w", s.Namespace, ClaimName(owner, name), err)
	}
	w, ok := fromClaim(&c)
	if !ok || w.Owner != owner || w.Name != name {
		return nil, ErrNotFound
	}
	return &w, nil
}

// fromClaim converts a claim; false when it is not a podide workspace.
func fromClaim(c *extv1beta1.SandboxClaim) (Workspace, bool) {
	if c.Labels[LabelWorkspace] != "true" || c.Annotations[AnnotationOwner] == "" {
		return Workspace{}, false
	}
	w := Workspace{
		Name: c.Labels[LabelName], ClaimName: c.Name, UID: c.UID, Owner: c.Annotations[AnnotationOwner],
		Environment: c.Spec.WarmPoolRef.Name, Created: c.CreationTimestamp.Time, Deleting: c.DeletionTimestamp != nil,
	}
	if u := c.Annotations[AnnotationSSHUser]; validSSHUser(u) {
		w.SSHUser = u
	}
	if f := c.Annotations[AnnotationFolder]; validFolder(f) {
		w.Folder = f
	}
	cond := meta.FindStatusCondition(c.Status.Conditions, "Ready")
	if cond != nil && cond.Status != metav1.ConditionTrue {
		w.Reason = cond.Reason
		if cond.Message != "" {
			w.Reason += ": " + cond.Message
		}
	}
	if cond != nil && cond.Status == metav1.ConditionTrue && len(c.Status.SandboxStatus.PodIPs) > 0 && !w.Deleting {
		w.Ready = true
		w.PodIP = c.Status.SandboxStatus.PodIPs[0]
	}
	return w, true
}

// Environment is a SandboxWarmPool users may create workspaces from.
type Environment struct {
	Name        string
	Description string
	SSHUser     string // see AnnotationSSHUser; "" if unset or invalid
	Folder      string
}

// Environments lists the offered warm pools.
func (s *Store) Environments(ctx context.Context) ([]Environment, error) {
	var pools extv1beta1.SandboxWarmPoolList
	if err := s.Client.List(ctx, &pools, client.InNamespace(s.Namespace), client.MatchingLabels{LabelEnabled: "true"}); err != nil {
		return nil, fmt.Errorf("list SandboxWarmPools: %w", err)
	}
	out := make([]Environment, 0, len(pools.Items))
	for _, p := range pools.Items {
		e := Environment{
			Name: p.Name, Description: p.Annotations[AnnotationDescription],
			SSHUser: p.Annotations[AnnotationSSHUser], Folder: p.Annotations[AnnotationFolder],
		}
		if !validSSHUser(e.SSHUser) || !validFolder(e.Folder) {
			// Create refuses it, so do not offer it.
			slog.WarnContext(ctx, "SandboxWarmPool has an invalid ssh-user or folder annotation; not offered",
				"pool", p.Name, "ssh-user", e.SSHUser, "folder", e.Folder)
			continue
		}
		out = append(out, e)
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
		// The label is only a filter; the annotation is the identity.
		if w, ok := fromClaim(&claims.Items[i]); ok && w.Owner == owner {
			out = append(out, w)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// checkTemplate refuses a template that would reject the claim's env
// (agent-sandbox's default policy is Disallowed), so the user gets an
// error now instead of a workspace that never starts.
func checkTemplate(t *extv1beta1.SandboxTemplate) error {
	policy := t.Spec.EnvVarsInjectionPolicy
	if policy != extv1beta1.EnvVarsInjectionPolicyAllowed && policy != extv1beta1.EnvVarsInjectionPolicyOverrides {
		return fmt.Errorf("%w: SandboxTemplate %s needs envVarsInjectionPolicy Allowed or Overrides", ErrEnvironmentUnusable, t.Name)
	}
	cs := t.Spec.PodTemplate.Spec.Containers
	if len(cs) == 0 {
		return fmt.Errorf("%w: SandboxTemplate %s has no containers", ErrEnvironmentUnusable, t.Name)
	}
	if policy == extv1beta1.EnvVarsInjectionPolicyAllowed {
		if len(cs[0].EnvFrom) > 0 {
			return fmt.Errorf("%w: container %s of SandboxTemplate %s uses envFrom, which policy Allowed rejects", ErrEnvironmentUnusable, cs[0].Name, t.Name)
		}
		for _, e := range cs[0].Env {
			if e.Name == EnvPrincipals {
				return fmt.Errorf("%w: SandboxTemplate %s sets %s itself", ErrEnvironmentUnusable, t.Name, EnvPrincipals)
			}
		}
	}
	return nil
}

// Create claims workspace name from environment for owner.
func (s *Store) Create(ctx context.Context, name, environment, owner string) (*Workspace, error) {
	if !ValidName(name) || owner == "" {
		return nil, fmt.Errorf("invalid workspace name %q", name)
	}
	if !dnsNameRE.MatchString(environment) {
		return nil, ErrUnknownEnvironment
	}
	var pool extv1beta1.SandboxWarmPool
	err := s.Client.Get(ctx, types.NamespacedName{Namespace: s.Namespace, Name: environment}, &pool)
	if apierrors.IsNotFound(err) || (err == nil && pool.Labels[LabelEnabled] != "true") {
		return nil, ErrUnknownEnvironment
	}
	if err != nil {
		return nil, fmt.Errorf("get SandboxWarmPool %s: %w", environment, err)
	}
	var tmpl extv1beta1.SandboxTemplate
	if err := s.Client.Get(ctx, types.NamespacedName{Namespace: s.Namespace, Name: pool.Spec.TemplateRef.Name}, &tmpl); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: SandboxTemplate %s is missing", ErrEnvironmentUnusable, pool.Spec.TemplateRef.Name)
		}
		return nil, fmt.Errorf("get SandboxTemplate %s: %w", pool.Spec.TemplateRef.Name, err)
	}
	if err := checkTemplate(&tmpl); err != nil {
		return nil, err
	}
	annotations := map[string]string{AnnotationOwner: owner}
	for _, a := range []struct {
		key   string
		valid func(string) bool
	}{{AnnotationSSHUser, validSSHUser}, {AnnotationFolder, validFolder}} {
		v := pool.Annotations[a.key]
		if !a.valid(v) {
			return nil, fmt.Errorf("%w: SandboxWarmPool %s has an invalid %s annotation", ErrEnvironmentUnusable, pool.Name, a.key)
		}
		if v != "" {
			annotations[a.key] = v
		}
	}
	principal := sshca.OwnerPrincipal(owner)
	c := &extv1beta1.SandboxClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:        ClaimName(owner, name),
			Namespace:   s.Namespace,
			Labels:      map[string]string{LabelWorkspace: "true", LabelName: name, LabelOwnerPrincipal: principal},
			Annotations: annotations,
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
		return nil, fmt.Errorf("create SandboxClaim %s: %w", c.Name, err)
	}
	w, _ := fromClaim(c)
	return &w, nil
}

// Delete deletes w, but only the very claim w was read from (UID
// precondition), and in the foreground: the claim, and so the name, stays
// until its Sandbox, Pod and volumes are gone.
func (s *Store) Delete(ctx context.Context, w *Workspace) error {
	c := &extv1beta1.SandboxClaim{ObjectMeta: metav1.ObjectMeta{Name: w.ClaimName, Namespace: s.Namespace}}
	err := s.Client.Delete(ctx, c, client.Preconditions{UID: &w.UID}, client.PropagationPolicy(metav1.DeletePropagationForeground))
	if apierrors.IsNotFound(err) {
		return ErrNotFound
	}
	if apierrors.IsConflict(err) {
		return ErrChanged
	}
	if err != nil {
		return fmt.Errorf("delete SandboxClaim %s: %w", w.ClaimName, err)
	}
	return nil
}
