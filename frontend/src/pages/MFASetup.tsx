import { useState } from "react";
import { api } from "../api";

export default function MFASetup() {
  const [step, setStep] = useState<"idle" | "setup" | "verify" | "done" | "disable">("idle");
  const [secret, setSecret] = useState("");
  const [qrUrl, setQrUrl] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [mfaEnabled, setMfaEnabled] = useState(false);

  async function startSetup() {
    setError("");
    try {
      const res = await api.post<{ secret: string; qr_url: string }>(
        "/auth/mfa/setup"
      );
      setSecret(res.secret);
      setQrUrl(res.qr_url);
      setStep("setup");
    } catch (e: any) {
      setError(e.message || "Failed to start MFA setup");
    }
  }

  async function verifyAndEnable() {
    setError("");
    try {
      await api.post(`/auth/mfa/verify?code=${code}`);
      setMfaEnabled(true);
      setStep("done");
      setCode("");
    } catch (e: any) {
      setError(e.message || "Invalid MFA code");
    }
  }

  async function disableMFA() {
    setError("");
    try {
      await api.post(`/auth/mfa/disable?code=${code}`);
      setMfaEnabled(false);
      setStep("idle");
      setCode("");
    } catch (e: any) {
      setError(e.message || "Invalid MFA code");
    }
  }

  return (
    <div className="max-w-lg mx-auto p-6">
      <h1 className="text-2xl font-bold mb-6">Multi-Factor Authentication (MFA)</h1>

      {error && (
        <div className="bg-red-900/30 border border-red-700 text-red-300 px-4 py-3 rounded mb-4">
          {error}
        </div>
      )}

      {step === "idle" && (
        <div className="space-y-4">
          <p className="text-gray-300">
            MFA adds an extra layer of security to your account. Once enabled,
            you'll need to enter a code from your authenticator app each time you log in.
          </p>
          {mfaEnabled ? (
            <div className="space-y-4">
              <div className="bg-green-900/30 border border-green-700 text-green-300 px-4 py-3 rounded">
                MFA is currently enabled.
              </div>
              <button
                onClick={() => setStep("disable")}
                className="px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded"
              >
                Disable MFA
              </button>
            </div>
          ) : (
            <button
              onClick={startSetup}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded"
            >
              Enable MFA
            </button>
          )}
        </div>
      )}

      {step === "setup" && (
        <div className="space-y-4">
          <p className="text-gray-300">
            1. Scan this QR code with your authenticator app (Google Authenticator, Authy, etc.):
          </p>
          <div className="flex justify-center">
            <img src={qrUrl} alt="MFA QR Code" className="border rounded" />
          </div>
          <div className="bg-gray-800 p-3 rounded">
            <p className="text-sm text-gray-400 mb-1">Manual entry key:</p>
            <code className="text-sm text-white break-all">{secret}</code>
          </div>
          <p className="text-gray-300">2. Enter the 6-digit code from your authenticator app:</p>
          <div className="flex gap-2">
            <input
              type="text"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="000000"
              maxLength={6}
              className="flex-1 px-3 py-2 bg-gray-800 border border-gray-600 rounded text-white"
            />
            <button
              onClick={verifyAndEnable}
              disabled={code.length !== 6}
              className="px-4 py-2 bg-green-600 hover:bg-green-700 text-white rounded disabled:opacity-50"
            >
              Verify & Enable
            </button>
          </div>
          <button onClick={() => setStep("idle")} className="text-sm text-gray-400 hover:text-white">
            Cancel
          </button>
        </div>
      )}

      {step === "done" && (
        <div className="space-y-4">
          <div className="bg-green-900/30 border border-green-700 text-green-300 px-4 py-3 rounded">
            MFA has been enabled successfully! You'll need your authenticator app to log in from now on.
          </div>
          <button
            onClick={() => setStep("idle")}
            className="px-4 py-2 bg-gray-600 hover:bg-gray-700 text-white rounded"
          >
            Back
          </button>
        </div>
      )}

      {step === "disable" && (
        <div className="space-y-4">
          <p className="text-gray-300">
            Enter your current MFA code to confirm disabling:
          </p>
          <div className="flex gap-2">
            <input
              type="text"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="000000"
              maxLength={6}
              className="flex-1 px-3 py-2 bg-gray-800 border border-gray-600 rounded text-white"
            />
            <button
              onClick={disableMFA}
              disabled={code.length !== 6}
              className="px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded disabled:opacity-50"
            >
              Disable MFA
            </button>
          </div>
          <button onClick={() => setStep("idle")} className="text-sm text-gray-400 hover:text-white">
            Cancel
          </button>
        </div>
      )}
    </div>
  );
}
