import { mountPdsDashboard } from "./index.tsx";

const root = document.querySelector<HTMLElement>("#app");
if (root) {
  const params = new URLSearchParams(globalThis.location?.search ?? "");
  const defaultOrigin =
    typeof globalThis.location?.origin === "string" &&
    globalThis.location.origin.length > 0 &&
    globalThis.location.origin !== "null"
      ? globalThis.location.origin
      : "http://127.0.0.1:2583";
  const initialEndpoint = params.get("endpoint") ?? defaultOrigin;
  const authParam = params.get("auth");
  const initialAuthMode = authParam === "password" ? "password" : "oauth";
  mountPdsDashboard(root, {
    initialEndpoint,
    initialAuthMode,
    initialUrl: globalThis.location?.href,
    styles: false,
  });
}
