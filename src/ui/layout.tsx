import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { UI_STYLES } from "../generated/ui-styles.js";

export interface PageShellProps {
  title: string;
  product: string;
  heading: string;
  description?: string;
  step?: string;
  wide?: boolean;
  children: ReactNode;
  footer?: ReactNode;
}

export function Alert({ tone, children }: { tone: "info" | "success" | "error" | "warning"; children: ReactNode }) {
  return <div className={`ui-alert-${tone}`}>{children}</div>;
}

export function Field({
  label,
  htmlFor,
  hint,
  children,
}: {
  label: ReactNode;
  htmlFor?: string;
  hint?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="ui-field">
      <label className="ui-label" htmlFor={htmlFor}>
        {label}
      </label>
      {hint ? <span className="ui-hint">{hint}</span> : null}
      {children}
    </div>
  );
}

export function InlineCheck({ children }: { children: ReactNode }) {
  return <label className="ui-inline-check">{children}</label>;
}

function Shell(props: PageShellProps) {
  return (
    <html lang="en">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="color-scheme" content="light" />
        <title>{props.title}</title>
        <style dangerouslySetInnerHTML={{ __html: UI_STYLES }} />
      </head>
      <body>
        <div className="ui-page">
          <div className="ui-glow ui-glow-one" aria-hidden="true" />
          <div className="ui-glow ui-glow-two" aria-hidden="true" />
          <main className={`ui-shell${props.wide ? " ui-shell-wide" : ""}`}>
            <header className="ui-header">
              <div className="ui-brand">
                <span className="brand-mark" aria-hidden="true" />
                <span>{props.product}</span>
              </div>
              {props.step ? <span className="ui-step">{props.step}</span> : null}
            </header>
            <section className="ui-card">
              <h1 className="ui-title">{props.heading}</h1>
              {props.description ? <p className="ui-lede">{props.description}</p> : null}
              {props.children}
            </section>
            {props.footer ? <footer className="ui-footer">{props.footer}</footer> : null}
          </main>
        </div>
      </body>
    </html>
  );
}

export function renderPage(props: PageShellProps): string {
  return `<!doctype html>${renderToStaticMarkup(<Shell {...props} />)}`;
}
