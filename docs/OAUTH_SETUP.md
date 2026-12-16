# Google and GitHub sign-in

CyberShield uses the OAuth 2.0 authorization code flow with PKCE for both providers. The backend exchanges codes, validates provider email claims, and creates the regular CyberShield session cookie. Only verified email addresses are accepted; accounts are matched by their normalized, verified email address.

## Local setup

Register OAuth clients with Google and GitHub. For the current Vite development origin, configure these callback URLs with the providers:

```text
http://127.0.0.1:3000/api/auth/oauth/google/callback
http://127.0.0.1:3000/api/auth/oauth/github/callback
```

Set the client credentials in the environment used to launch the backend:

```text
CYBERSHIELD_APP_URL=http://127.0.0.1:3000
CYBERSHIELD_GOOGLE_CLIENT_ID=...
CYBERSHIELD_GOOGLE_CLIENT_SECRET=...
CYBERSHIELD_GITHUB_CLIENT_ID=...
CYBERSHIELD_GITHUB_CLIENT_SECRET=...
```

If a provider uses a different callback URL, set `CYBERSHIELD_GOOGLE_REDIRECT_URI` or `CYBERSHIELD_GITHUB_REDIRECT_URI` to the exact URL registered with that provider. Restart the backend after setting credentials. Keep client secrets out of source control.

For HTTPS deployments, set `CYBERSHIELD_APP_URL` to the frontend origin and `CYBERSHIELD_COOKIE_SECURE=1`. Register the matching `/api/auth/oauth/{provider}/callback` URLs with each provider.

Google requests the `openid email profile` scopes. GitHub requests `user:email` so the backend can select a verified primary address. If new CyberShield accounts are disabled with `CYBERSHIELD_REGISTRATION`, existing accounts can still sign in, but new provider users cannot register.
