package gateway

import (
	"context"
	"html/template"
	"log/slog"
	"net/http"
	"time"

	"github.com/guettli/podide/internal/client"
	"github.com/guettli/podide/internal/workspace"
)

// The workspace page: the signed-in user's workspaces with links that open
// them in VS Code through Remote-SSH, and forms to create and delete them.
// The links need no podide extension, only `podide login` once (which
// writes the ssh config) and the Remote-SSH extension.

type workspacesData struct {
	User, CSRF, Error, Message string
	Server, Prefix             string
	Workspaces                 []workspaceRow
	Environments               []workspace.Environment
	Confirm                    string // a workspace whose deletion awaits confirmation
	Name, Environment          string // the create form's input, kept after an error
}

type workspaceRow struct {
	Name, Environment, Status string
	SSH                       string       // ssh destination, e.g. vscode@podide.example.com--dev
	Open                      template.URL // empty while it is being deleted or without a login user
	Deleting, NoUser          bool
}

var workspacesTmpl = template.Must(template.New("workspaces").Parse(pageHead + `
{{if .Confirm}}
<form method="post" action="/workspaces/{{.Confirm}}/delete">
<p>Delete workspace <code>{{.Confirm}}</code> and all its files?</p>
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="confirm" value="yes">
<button>Delete</button> <a href="/workspaces">Cancel</a>
</form>
{{else}}
<h2>Your workspaces</h2>
{{if .Workspaces}}<table>
<tr><th>Name</th><th>Environment</th><th>Status</th><th></th></tr>
{{range .Workspaces}}<tr><td><code>{{.Name}}</code></td><td>{{.Environment}}</td><td>{{.Status}}</td>
<td>{{if .Open}}<a href="{{.Open}}">Open in VS Code</a>{{end}}
{{if not .Deleting}}<form class="inline" method="post" action="/workspaces/{{.Name}}/delete"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Delete</button></form>{{end}}</td></tr>
{{if not .Deleting}}<tr><td></td><td colspan="3" class="muted">{{if .NoUser}}The environment does not say which user to log in as: ssh &lt;user&gt;@{{.SSH}}{{else}}ssh {{.SSH}}{{end}}</td></tr>{{end}}
{{end}}</table>{{else}}<p>You have no workspaces yet.</p>{{end}}
{{if .Environments}}<h2>New workspace</h2>
<form method="post" action="/workspaces">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<p><label>Environment <select name="environment">{{range .Environments}}<option value="{{.Name}}"{{if eq .Name $.Environment}} selected{{end}}>{{.Name}}{{if .Description}} – {{.Description}}{{end}}</option>{{end}}</select></label>
<label>Name <input name="name" value="{{.Name}}" placeholder="random" size="14" pattern="[a-z]([a-z0-9\-]{0,38}[a-z0-9])?"></label>
<button>Create</button></p>
</form>{{end}}
<h2>Set up your computer once</h2>
<ol>
<li>Install the <a href="https://github.com/guettli/podide/releases/latest">podide CLI</a>,
e.g. <code>mise use -g github:guettli/podide</code>.</li>
<li>Run <code>podide login --server {{.Server}}</code>. It writes the ssh config for
<code>{{.Prefix}}--*</code>.</li>
<li>Install the <a href="https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-ssh">Remote - SSH</a>
extension in VS Code.</li>
</ol>
<p class="muted">Then the <em>Open in VS Code</em> links work, and so does <code>ssh</code> in a terminal.</p>
<form method="post" action="/auth/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Log out</button></form>
{{end}}
</body></html>
`))

// remoteLink opens folder on sshHost (<user>@<prefix>--<name>) in VS Code
// through Remote-SSH; without a folder it opens "/". Every part is checked: the name by
// workspace.ValidName, user and folder when the workspace package reads
// them from the claim, the prefix by AliasPrefix.
func remoteLink(sshHost, folder string) template.URL {
	if folder == "" {
		folder = "/"
	}
	// html/template drops URLs whose scheme is not http(s) or mailto; this
	// one has a fixed scheme and checked parts, so it is safe to mark.
	return template.URL("vscode://vscode-remote/ssh-remote+" + sshHost + folder) //nolint:gosec // see above
}

func (wb *web) workspacesData(ctx context.Context, s session) (workspacesData, error) {
	prefix := client.AliasPrefix(wb.cfg.ExternalURL)
	d := workspacesData{User: s.Name, CSRF: s.CSRF, Server: wb.cfg.ExternalURL.String(), Prefix: prefix}
	m := wb.gw.cfg.Manager
	list, err := m.List(ctx, s.Owner)
	if err != nil {
		return d, err
	}
	envs, err := m.Environments(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "list environments", "err", err)
		envs = nil // the list of workspaces is still useful
	}
	d.Environments = envs
	for _, ws := range list {
		// Without a user, Remote-SSH would log in as the local user, which
		// rarely exists in the image: no link then.
		host := prefix + "--" + ws.Name
		row := workspaceRow{Name: ws.Name, Environment: ws.Environment, SSH: host, Deleting: ws.Deleting, NoUser: ws.SSHUser == ""}
		if ws.SSHUser != "" {
			host = ws.SSHUser + "@" + host
			row.SSH = host
		}
		switch {
		case ws.Deleting:
			row.Status = "deleting"
		case ws.Ready:
			row.Status = "ready"
		default:
			row.Status = "starting"
			if ws.Reason != "" {
				row.Status += " (" + shorten(ws.Reason, 80) + ")"
			}
		}
		// ssh-proxy waits while a workspace starts, so starting ones get a
		// link, too.
		if !ws.Deleting && !row.NoUser {
			row.Open = remoteLink(host, ws.Folder)
		}
		d.Workspaces = append(d.Workspaces, row)
	}
	return d, nil
}

// showWorkspaces renders the page, with errMsg or msg on top; keep fills
// the create form.
func (wb *web) showWorkspaces(w http.ResponseWriter, r *http.Request, s session, status int, errMsg, msg string, keep ...string) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	d, err := wb.workspacesData(ctx, s)
	if err != nil {
		slog.ErrorContext(r.Context(), "list workspaces", "err", err)
		wb.page(w, http.StatusBadGateway, pageData{User: s.Name, Error: "Could not list your workspaces; see the gateway log. Reload the page to try again."})
		return
	}
	d.Error, d.Message = errMsg, msg
	if len(keep) == 2 {
		d.Name, d.Environment = keep[0], keep[1]
	}
	render(w, status, workspacesTmpl, d)
}

func (wb *web) workspacesPage(w http.ResponseWriter, r *http.Request) {
	s, ok := wb.requireSession(w, r, "workspaces")
	if !ok {
		return
	}
	// The notes after a create or delete; the names are only shown (and
	// escaped), so a crafted link can at most show a wrong note.
	var msg string
	q := r.URL.Query()
	if n := q.Get("created"); workspace.ValidName(n) {
		msg = "Created " + n + ". It takes a minute or two to start; Open in VS Code waits for it."
	} else if n := q.Get("deleted"); workspace.ValidName(n) {
		msg = "Deleting " + n + "; its pod and volumes go away in the background."
	}
	wb.showWorkspaces(w, r, s, http.StatusOK, "", msg)
}

// formSession checks a POST from the workspace page: session, CSRF token
// and origin.
func (wb *web) formSession(w http.ResponseWriter, r *http.Request) (session, bool) {
	s, ok := wb.requireSession(w, r, "workspaces")
	if !ok {
		return session{}, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !csrfOK(r, s) || !wb.sameOrigin(r) {
		wb.page(w, http.StatusBadRequest, pageData{User: s.Name, Error: "The form expired. Please reload the page."})
		return session{}, false
	}
	return s, true
}

func (wb *web) workspacesCreate(w http.ResponseWriter, r *http.Request) {
	s, ok := wb.formSession(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	name, env := r.PostFormValue("name"), r.PostFormValue("environment")
	ws, e := wb.gw.create(ctx, s.Owner, name, env)
	if e != nil {
		wb.showWorkspaces(w, r, s, e.status, e.msg, "", name, env)
		return
	}
	// Redirect, so a reload does not post again.
	http.Redirect(w, r, workspacesPath+"?created="+ws.Name, http.StatusSeeOther)
}

func (wb *web) workspacesDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := wb.formSession(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if !workspace.ValidName(name) {
		wb.showWorkspaces(w, r, s, http.StatusNotFound, "No such workspace.", "")
		return
	}
	if r.PostFormValue("confirm") != "yes" {
		render(w, http.StatusOK, workspacesTmpl, workspacesData{User: s.Name, CSRF: s.CSRF, Confirm: name})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if e := wb.gw.remove(ctx, s.Owner, name); e != nil {
		wb.showWorkspaces(w, r, s, e.status, e.msg, "")
		return
	}
	http.Redirect(w, r, workspacesPath+"?deleted="+name, http.StatusSeeOther)
}

// shorten cuts s to at most n runes.
func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
