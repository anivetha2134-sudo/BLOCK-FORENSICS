export class ApiError extends Error {
  constructor(status, message, code, data) {
    super(message || `HTTP ${status}`);
    this.status = status;
    this.code = code;
    this.data = data;
  }
}

async function request(path, opts = {}) {
  const { body, headers = {}, ...rest } = opts;
  const isForm = body instanceof FormData;
  const res = await fetch(`/api${path}`, {
    credentials: "include",
    headers: isForm ? headers : { "Content-Type": "application/json", ...headers },
    body: body !== undefined ? (isForm ? body : JSON.stringify(body)) : undefined,
    ...rest,
  });
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await res.json().catch(() => ({})) : await res.text();
  if (!res.ok) {
    const msg = typeof data === "object" && data?.error ? data.error : `Request failed (${res.status})`;
    throw new ApiError(res.status, msg, data?.code, data);
  }
  return data;
}

export const api = {
  get: (p) => request(p, { method: "GET" }),
  post: (p, body) => request(p, { method: "POST", body }),
  patch: (p, body) => request(p, { method: "PATCH", body }),
  del: (p) => request(p, { method: "DELETE" }),
  upload: (p, formData) => request(p, { method: "POST", body: formData }),
  async download(path, fallbackName) {
    const res = await fetch(`/api${path}`, { credentials: "include" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new ApiError(res.status, err.error || `Download failed (${res.status})`, err.code, err);
    }
    const blob = await res.blob();
    const cd = res.headers.get("content-disposition") || "";
    const match = cd.match(/filename="([^"]+)"/);
    const name = match ? decodeURIComponent(match[1]) : fallbackName || "download";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};
