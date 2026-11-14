package sdk

// reservedNames are the words a plugin may not use as its name (protocol
// section 9, "Reserved in protocol 0.1"): the commands of Podos and some
// words kept for later. The core refuses such a plugin at install; the SDK
// refuses it earlier. Keep this list equal to section 9.
var reservedNames = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range []string{
		// commands of the installed Podos version
		"daemon", "setup", "login", "logout", "context", "token", "whoami", "ca", "deploy", "ps", "logs",
		"releases", "down", "env", "secret", "cert", "init", "image", "manifest", "version", "help", "plugin",
		// words kept for later
		"build", "run", "exec", "start", "stop", "restart", "rollback", "status", "up", "ui", "volume",
		"backup", "restore", "registry", "node", "cluster", "namespace", "service", "job", "user", "role",
		"config", "upgrade", "install", "uninstall", "official", "podos", "system",
	} {
		m[w] = true
	}
	return m
}()
