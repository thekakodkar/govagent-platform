export class ApiError extends Error {
  constructor(status, body) {
    super(messageFrom(body, status));
    this.name = "ApiError";
    this.status = status;
    this.body = body;
  }
}

function messageFrom(body, status) {
  if (!body) return `Request failed (${status})`;
  const detail = body.detail;
  if (typeof detail === "string") return detail;
  if (detail && typeof detail === "object") {
    const reasons = Array.isArray(detail.reasons) ? detail.reasons : [];
    const head = detail.detail || detail.code || "Request failed";
    return [head, ...reasons].filter(Boolean).join("\n");
  }
  return `Request failed (${status})`;
}

export async function api(path, options = {}) {
  const headers = { accept: "application/json" };
  if (options.body) headers["content-type"] = "application/json";
  const response = await fetch(path, {
    credentials: "include",
    ...options,
    headers: { ...headers, ...(options.headers || {}) },
  });
  const text = await response.text();
  let body = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = { detail: text };
    }
  }
  if (!response.ok) throw new ApiError(response.status, body);
  return body;
}

export function reasonsOf(error) {
  const detail = error?.body?.detail;
  if (detail && typeof detail === "object" && Array.isArray(detail.reasons)) return detail.reasons;
  return [];
}
