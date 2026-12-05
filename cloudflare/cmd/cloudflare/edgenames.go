package main

// The names and token permissions of rounds 14e to 14h, fixed by the design
// notes and their security reviews. The rounds' own files use these; they do
// not spell the names again.

// Token permissions, as Cloudflare's dashboard names them. connect asks for
// none of them; without one the feature says which is missing.
const (
	// Round 14e: permAccessApps and permAccessOrg (access.go) are the login's.
	permCachePurge = "Zone, Cache Purge, Purge"          // round 14f
	permZoneWAF    = "Zone, Zone WAF, Edit"              // round 14g
	permR2         = "Account, Workers R2 Storage, Edit" // round 14h
)

// connSlug is the connection's label in the form of the tunnel's name: lower
// case, every character but a-z, 0-9, '-' and '.' as '-'.
func (p *plugin) connSlug() string {
	return p.tunnelName()[len("ulvo-"+p.serverID+"-"):]
}

// loginPrefix is the start of the name of every Access policy and application
// of round 14e on this server and connection: "ulvo-<server id>-<connection>-
// login_" (the review of 14e, 1). Removal deletes this prefix only (E5, E8).
// The "_" ends the prefix: the slug's alphabet (a-z, 0-9, '-', '.') has none,
// so one connection's prefix is never the start of another's (fix list row
// 9: "a" and "a-login-x" once swept each other's objects).
func (p *plugin) loginPrefix() string { return p.tunnelName() + "-login_" }

// loginObjectName is the name of the reusable policy and of the application
// of one login: loginPrefix and the want's Name.
func (p *plugin) loginObjectName(want string) string { return p.loginPrefix() + want }

// allowDescription is the description of the one custom rule per zone of
// round 14g: "ulvo-<server id>-<connection>-allow" (the review of 14g, 1).
// Only a rule with exactly this description and action block is ours (G8).
func (p *plugin) allowDescription() string { return p.tunnelName() + "-allow" }

// backupBucket is the bucket of round 14h: "ulvo-<server id>-backup", one per
// server (the default connection only), never deleted (H5, H9).
func (p *plugin) backupBucket() string { return "ulvo-" + p.serverID + "-backup" }
