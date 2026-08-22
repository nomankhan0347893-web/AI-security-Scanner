export const API_BASE_URL = "http://127.0.0.1:8000";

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
