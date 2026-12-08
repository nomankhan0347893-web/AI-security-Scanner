export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";

export async function startScan(targetUrl, verificationToken) {
  const response = await fetch(`${API_BASE_URL}/api/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target_url: targetUrl,
      verification_token: verificationToken
    })
  });
  if (!response.ok) {
    throw new Error(`Scan initiation failed: ${response.statusText}`);
  }
  return await response.json();
}

export async function getScanStatus(scanId) {
  const response = await fetch(`${API_BASE_URL}/api/scan/${scanId}`);
  if (!response.ok) {
    throw new Error(`Failed to fetch scan details`);
  }
  return await response.json();
}

export async function runScanStream(targetUrl, verificationToken, { onUpdate, signal } = {}) {
  const response = await fetch(`${API_BASE_URL}/api/scan/run`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "text/event-stream"
    },
    body: JSON.stringify({
      target_url: targetUrl,
      verification_token: verificationToken
    }),
    signal
  });

  if (!response.ok) {
    let detail = response.statusText;
    try {
      const errBody = await response.json();
      if (errBody?.detail) {
        detail = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail);
      }
    } catch {
      // Ignore non-JSON error bodies
    }
    throw new Error(`Scan failed (${response.status}): ${detail}`);
  }

  if (!response.body) {
    throw new Error("Streaming response is not supported by this browser.");
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;

    buffer += decoder.decode(value, { stream: true });
    const events = buffer.split("\n\n");
    buffer = events.pop() || "";

    for (const evt of events) {
      const dataLines = evt
        .split("\n")
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trimStart());

      if (dataLines.length === 0) continue;
      const payload = JSON.parse(dataLines.join("\n"));
      if (onUpdate) onUpdate(payload);
    }
  }
}
