import type { TokenSummary } from "../auth/store.js";
import { Alert, Field, renderPage } from "./layout.js";

const PRODUCT = "Tempo MCP";

function connectErrorText(code: string | undefined): string {
  switch (code) {
    case "invalid_form":
      return "Complete the form and submit it again.";
    case "connect_failed":
      return "The Tempo API token could not be verified. Check it and try again.";
    case "session_expired":
      return "Your connection session expired. Please connect again.";
    default:
      return "";
  }
}

export function noticePage(title: string, message: string): string {
  return renderPage({
    title,
    product: PRODUCT,
    heading: title,
    children: <Alert tone="info">{message}</Alert>,
  });
}

export function connectPage(args: {
  error?: string;
  oauth: boolean;
  idp?: boolean;
  idpBaseUrl?: string;
  oauthStateToken?: string;
  baseUrl: string;
}): string {
  const message = connectErrorText(args.error);
  return renderPage({
    title: "Connect Tempo - Tempo MCP",
    product: PRODUCT,
    heading: "Connect Tempo",
    description: args.idp
      ? "Connect the Tempo account you want this MCP client to access. After verification you will return to the central sign-in page for consent."
      : args.oauth
        ? "Approve the MCP client by connecting the Tempo account you want it to access."
        : "Connect Tempo with an API token. The token is encrypted at rest and never displayed again.",
    step: args.idp ? "Provider setup" : args.oauth ? "Step 2 of 3 · Connect Tempo" : undefined,
    children: (
      <>
        {args.idpBaseUrl ? (
          <div className="ui-actions !mt-0">
            <a className="ui-button-secondary" href={`${args.idpBaseUrl.replace(/\/+$/, "")}/login`}>
              Sign in with central IdP
            </a>
          </div>
        ) : null}
        {message ? <Alert tone="error">{message}</Alert> : null}
        <form method="post" action="/connect">
          {args.oauthStateToken ? <input type="hidden" name="oauth_state" defaultValue={args.oauthStateToken} /> : null}
          <Field
            label="Tempo API token"
            htmlFor="apiToken"
            hint="Create a token scoped to the Tempo account this MCP should access."
          >
            <input
              className="ui-input"
              id="apiToken"
              name="apiToken"
              type="password"
              autoComplete="off"
              required
              placeholder="Tempo API token"
            />
          </Field>
          <Field
            label={<>Tempo API base URL <span className="font-normal text-slate-500">(optional)</span></>}
            htmlFor="baseUrl"
          >
            <input className="ui-input" id="baseUrl" name="baseUrl" type="url" defaultValue={args.baseUrl} />
          </Field>
          <div className="ui-actions">
            <button className="ui-button-primary" type="submit">
              Verify &amp; Connect
            </button>
          </div>
        </form>
      </>
    ),
    footer: "This form accepts only a Tempo API token. Write and destructive tools are disabled by default.",
  });
}

export function connectedPage(args: {
  tokens: TokenSummary[];
  token?: string;
  now: Date;
}): string {
  const tokens = args.tokens.length ? (
    <ul className="ui-list">
      {args.tokens.map((token) => {
        const active = !token.revokedAt && token.expiresAt.getTime() > args.now.getTime();
        return (
          <li className="ui-list-row" key={token.tokenId}>
            <span>
              <span className="font-mono text-xs text-slate-700">{token.scope}</span>
              <span className="ml-2 text-slate-500">created {token.createdAt.toISOString()}</span>
            </span>
            {active ? (
              <form method="post" action="/tokens/revoke">
                <input type="hidden" name="tokenId" defaultValue={token.tokenId} />
                <button className="ui-button-secondary !px-3 !py-1.5" type="submit">
                  Revoke
                </button>
              </form>
            ) : (
              <span className="ui-pill ui-pill-muted">{token.revokedAt ? "Revoked" : "Expired"}</span>
            )}
          </li>
        );
      })}
    </ul>
  ) : (
    <Alert tone="info">No tokens have been issued.</Alert>
  );

  return renderPage({
    title: "Tempo Connected - Tempo MCP",
    product: PRODUCT,
    heading: "Tempo MCP",
    description: "Your Tempo connection is active.",
    step: "Connected",
    children: (
      <>
        <Alert tone="success">Tempo connection verified.</Alert>
        <Alert tone="info">Provider credentials and settings are not displayed. Session details are kept server-side.</Alert>
        {args.token ? (
          <>
            <h2 className="ui-section-title">Your MCP bearer token</h2>
            <Alert tone="warning">Copy this token now. It is shown only once.</Alert>
            <code className="ui-code">{args.token}</code>
          </>
        ) : (
          <Alert tone="info">No new token to display. Create one below when you need a token for an MCP client.</Alert>
        )}
        <h2 className="ui-section-title">MCP endpoint</h2>
        <p className="text-sm leading-6 text-slate-600">
          Use <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">/mcp</code> with{" "}
          <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">
            Authorization: Bearer &lt;token&gt;
          </code>
          .
        </p>
        <h2 className="ui-section-title">Tokens</h2>
        {tokens}
        <div className="ui-actions">
          <form method="post" action="/tokens">
            <button className="ui-button-secondary" type="submit">
              Create new token
            </button>
          </form>
          <form method="post" action="/logout">
            <button className="ui-button-danger" type="submit">
              Disconnect
            </button>
          </form>
        </div>
      </>
    ),
  });
}
