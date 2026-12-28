// Package catalog holds what Fob knows about common services: where a token may
// be sent, how it is attached, and what to do first if the account is attacked.
package catalog

import (
	"sort"

	"fob/internal/vault"
)

type Service struct {
	ID    string
	Title string
	Tier  int // recovery order; see Tiers

	Hosts []string
	Auth  vault.Auth
	Env   string
	Ask   string   // when confirming is on; default "writes"
	Guard []string // reads that hand out more credentials, so they always ask
	Check string   // harmless GET that proves a token works

	RotateURL string
	Root      string   // what to keep in the break-glass drawer
	Recover   []string // first moves after a compromise
}

// Tiers is the order to take accounts back in. Whoever holds an earlier tier can
// reset the later ones, so working out of order hands them back to the attacker.
var Tiers = []string{
	"",
	"Email and sign-in",
	"Domains and DNS",
	"Code and source control",
	"Cloud and hosting",
	"Data",
	"Money",
	"Metered APIs",
	"Chat and work tools",
	"Everything else",
}

var bearer = vault.Auth{Type: "bearer"}

var services = []Service{
	{ID: "google", Title: "Google account", Tier: 1,
		RotateURL: "https://myaccount.google.com/security",
		Root:      "account password and 2-step backup codes",
		Recover: []string{
			"Sign out every other device: https://myaccount.google.com/device-activity",
			"Remove third-party access you don't recognise: https://myaccount.google.com/connections",
			"Check recovery email and phone, then Gmail filters, forwarding and delegates",
			"Change the password and make new backup codes",
		}},
	{ID: "email", Title: "Primary email", Tier: 1,
		Root:    "account password and recovery codes",
		Recover: []string{"Sign out all sessions", "Check forwarding rules, filters and recovery contacts", "Change the password and reset 2FA"}},
	{ID: "registrar", Title: "Domain registrar", Tier: 2,
		Root:    "owner login, 2FA recovery codes and account PIN",
		Recover: []string{"Confirm transfer lock is on for every domain", "Compare nameservers and contact email with what you expect", "Change the password and reset 2FA"}},
	{ID: "cloudflare", Title: "Cloudflare", Tier: 2,
		Hosts: []string{"api.cloudflare.com"}, Auth: bearer, Env: "CLOUDFLARE_API_TOKEN", Check: "/client/v4/user/tokens/verify",
		RotateURL: "https://dash.cloudflare.com/profile/api-tokens",
		Root:      "super administrator login and 2FA recovery codes",
		Recover:   []string{"Remove members you don't recognise", "Review the audit log for DNS, Worker and tunnel changes", "Roll every API token and the global API key"}},
	{ID: "github", Title: "GitHub", Tier: 3,
		Hosts: []string{"api.github.com"}, Auth: bearer, Env: "GH_TOKEN", Check: "/user",
		RotateURL: "https://github.com/settings/tokens",
		Root:      "organization owner login and 2FA recovery codes",
		Recover: []string{
			"End other sessions: https://github.com/settings/sessions",
			"Read the security log: https://github.com/settings/security-log",
			"Remove unknown SSH keys, deploy keys, OAuth apps, webhooks and organization owners",
			"Check recent changes to workflows, then replace every Actions secret",
		}},
	{ID: "capy", Title: "Capy", Tier: 3,
		Hosts: []string{"api.capy.ai"}, Auth: bearer, Env: "CAPY_API_KEY", Check: "/api/v1/projects",
		RotateURL: "https://capy.ai/settings/api",
		Root:      "organization owner login",
		Recover:   []string{"Revoke every API key you don't recognise: https://capy.ai/settings/api", "Read the audit log for new members and service users", "Treat every project environment variable as exposed and replace it at its source"}},
	{ID: "aws", Title: "AWS", Tier: 4,
		Env: "AWS_SECRET_ACCESS_KEY", RotateURL: "https://console.aws.amazon.com/iam/home#/security_credentials",
		Root: "root user password and MFA recovery",
		Recover: []string{
			"Deactivate exposed access keys before deleting them, so CloudTrail stays readable",
			"Look for new IAM users, roles, access keys and trust policies",
			"Check every region for instances you did not start",
		}},
	{ID: "vercel", Title: "Vercel", Tier: 4,
		Hosts: []string{"api.vercel.com"}, Auth: bearer, Env: "VERCEL_TOKEN", Check: "/v2/user", Guard: []string{"/env"},
		RotateURL: "https://vercel.com/account/settings/tokens",
		Root:      "team owner login and recovery codes",
		Recover:   []string{"Remove unknown team members and integrations", "Review recent deployments and domains", "Treat every environment variable as exposed and replace it at its source"}},
	{ID: "railway", Title: "Railway", Tier: 4,
		Hosts: []string{"backboard.railway.com"}, Auth: bearer, Env: "RAILWAY_API_TOKEN",
		RotateURL: "https://railway.com/account/tokens",
		Root:      "workspace admin login and recovery codes",
		Recover:   []string{"Remove unknown workspace members", "Replace project and account tokens", "Treat every service variable as exposed"}},
	{ID: "digitalocean", Title: "DigitalOcean", Tier: 4,
		Hosts: []string{"api.digitalocean.com"}, Auth: bearer, Env: "DIGITALOCEAN_ACCESS_TOKEN", Check: "/v2/account",
		RotateURL: "https://cloud.digitalocean.com/account/api/tokens",
		Root:      "team owner login and backup codes",
		Recover:   []string{"Remove unknown team members and SSH keys", "Look for droplets you did not start", "Replace API and Spaces keys"}},
	{ID: "supabase", Title: "Supabase", Tier: 5,
		Hosts: []string{"api.supabase.com"}, Auth: bearer, Env: "SUPABASE_ACCESS_TOKEN", Check: "/v1/projects",
		Guard:     []string{"/api-keys", "/secrets", "/config"},
		RotateURL: "https://supabase.com/dashboard/account/tokens",
		Root:      "organization owner login and recovery codes",
		Recover:   []string{"Remove unknown organization members", "Rotate project API keys and the database password", "Look for new database roles, functions and triggers"}},
	{ID: "database", Title: "Database", Tier: 5, Env: "DATABASE_URL",
		Root:    "superuser connection string",
		Recover: []string{"Change every role's password", "Look for new roles and grants", "Confirm a backup from before the attack can be restored"}},
	{ID: "stripe", Title: "Stripe", Tier: 6,
		Hosts: []string{"api.stripe.com"}, Auth: bearer, Env: "STRIPE_API_KEY", Check: "/v1/balance",
		RotateURL: "https://dashboard.stripe.com/apikeys",
		Root:      "account owner login and backup code",
		Recover:   []string{"Check payout bank accounts and pending payouts first", "Remove unknown team members and webhook endpoints", "Roll all secret and restricted keys"}},
	{ID: "openai", Title: "OpenAI", Tier: 7,
		Hosts: []string{"api.openai.com"}, Auth: bearer, Env: "OPENAI_API_KEY", Check: "/v1/models",
		RotateURL: "https://platform.openai.com/api-keys",
		Root:      "organization owner login",
		Recover:   []string{"Delete exposed keys", "Check usage and set a spending limit", "Remove unknown members and service accounts"}},
	{ID: "anthropic", Title: "Anthropic", Tier: 7,
		Hosts: []string{"api.anthropic.com"}, Auth: vault.Auth{Type: "header", Name: "X-Api-Key"}, Env: "ANTHROPIC_API_KEY", Check: "/v1/models",
		RotateURL: "https://platform.claude.com/settings/keys",
		Root:      "organization admin login",
		Recover:   []string{"Disable exposed keys", "Check usage and set a spending limit", "Remove unknown members"}},
	{ID: "openrouter", Title: "OpenRouter", Tier: 7,
		Hosts: []string{"openrouter.ai"}, Auth: bearer, Env: "OPENROUTER_API_KEY", Check: "/api/v1/key",
		RotateURL: "https://openrouter.ai/keys",
		Root:      "account login",
		Recover:   []string{"Delete exposed keys", "Check usage and set a spending limit on each key"}},
	{ID: "resend", Title: "Resend", Tier: 7,
		Hosts: []string{"api.resend.com"}, Auth: bearer, Env: "RESEND_API_KEY", Check: "/domains",
		RotateURL: "https://resend.com/api-keys",
		Recover:   []string{"Delete exposed keys", "Check recent sends for phishing in your name"}},
	{ID: "twilio", Title: "Twilio", Tier: 7,
		Hosts: []string{"api.twilio.com"}, Auth: vault.Auth{Type: "basic"},
		RotateURL: "https://console.twilio.com",
		Root:      "account owner login and recovery code",
		Recover:   []string{"Rotate the auth token and API keys", "Check message logs, since numbers can receive your 2FA codes"}},
	// Slack's API accepts writes sent as GET, so method alone proves nothing.
	{ID: "slack", Title: "Slack", Tier: 8,
		Hosts: []string{"slack.com"}, Auth: bearer, Env: "SLACK_BOT_TOKEN", Ask: "always", Check: "/api/auth.test",
		RotateURL: "https://api.slack.com/apps",
		Root:      "workspace primary owner login",
		Recover:   []string{"Sign out all sessions for affected people", "Remove unknown apps and tokens", "Warn the team: messages may come from the attacker"}},
	{ID: "linear", Title: "Linear", Tier: 8,
		Hosts: []string{"api.linear.app"}, Auth: vault.Auth{Type: "header", Name: "Authorization"}, Env: "LINEAR_API_KEY",
		RotateURL: "https://linear.app/settings/account/security",
		Recover:   []string{"Revoke exposed API keys and unknown sessions", "Search issues for pasted secrets"}},
}

// Anywhere, as an entry's only host, lets its key go to any https website.
const Anywhere = "*"

// Fill works out where a key may go when nobody said. A service Fob knows uses
// that service's rules, a login goes nowhere, and any other key goes anywhere.
func Fill(e vault.Entry) vault.Entry {
	if e.File != "" || len(e.Hosts) > 0 || e.Env != "" || e.Account != "" || e.Drawer != vault.Daily {
		return e
	}
	if s, known := Get(e.Service); known {
		e.Hosts, e.Auth, e.Env, e.Guard = append([]string(nil), s.Hosts...), s.Auth, s.Env, s.Guard
		return e
	}
	e.Hosts = []string{Anywhere}
	return e
}

func All() []Service {
	out := append([]Service(nil), services...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Tier < out[j].Tier })
	return out
}

// Get returns the service called id. Unknown services get cautious defaults.
func Get(id string) (Service, bool) {
	for _, s := range services {
		if s.ID == id {
			if s.Ask == "" {
				s.Ask = "writes"
			}
			return s, true
		}
	}
	if id == SavedFile {
		return Service{ID: id, Title: "Saved files", Tier: len(Tiers) - 1, Ask: "writes",
			Recover: []string{"Replace every key and password inside these files, where each one was made"}}, true
	}
	return Service{ID: id, Title: id, Tier: len(Tiers) - 1, Auth: bearer, Ask: "always",
		Recover: []string{"End other sessions and remove unknown members", "Replace every key", "Review recent activity"}}, false
}
