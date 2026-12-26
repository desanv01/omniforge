export const issuer = "http://127.0.0.1:8837/realms/omniforge-workbench";
export const valuePattern = /^[A-Za-z0-9_-]{43}$/;

// Only the pinned local realm may receive this single interactive request.
// Refuse a changed client, callback, grant type or extra fields even if the
// authority itself is correct.
export function validAuthorization(value: string, origin: string) {
  const endpoint = `${issuer}/protocol/openid-connect/auth`;
  if (value.length > 2048 || !value.startsWith(`${endpoint}?`) || value.includes("#")) return false;
  if (!/^http:\/\/127\.0\.0\.1:\d{4,5}$/.test(origin)) return false;
  const params = new URLSearchParams(value.slice(endpoint.length + 1));
  const fixed = {
    client_id: "omniforge-workbench",
    scope: "openid",
    prompt: "login",
    redirect_uri: `${origin}/api/auth/oidc/callback`,
    response_type: "code",
    response_mode: "query",
    code_challenge_method: "S256",
  };
  return (
    params.size === 10 &&
    Object.entries(fixed).every(([name, expected]) => params.get(name) === expected) &&
    ["state", "nonce", "code_challenge"].every((name) => valuePattern.test(params.get(name) ?? ""))
  );
}
