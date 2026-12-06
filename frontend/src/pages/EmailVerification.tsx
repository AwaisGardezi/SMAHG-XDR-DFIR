import { useEffect, useState } from "react";
import { api } from "../api";

export default function EmailVerification() {
  const [status, setStatus] = useState<"verifying" | "done" | "error" | "resend">("verifying");
  const [message, setMessage] = useState("");
  const [resent, setResent] = useState(false);

  useEffect(() => {
    const hash = window.location.hash;
    const match = hash.match(/verify-email=(.+)/);
    if (match) {
      verifyEmail(match[1]);
    } else {
      setStatus("resend");
    }
  }, []);

  async function verifyEmail(token: string) {
    try {
      await api.post(`/auth/verify-email?token=${token}`);
      setStatus("done");
      setMessage("Your email has been verified successfully!");
    } catch (e: any) {
      setStatus("error");
      setMessage(e.message || "Verification failed — the link may have expired.");
    }
  }

  async function resendVerification() {
    try {
      await api.post("/auth/resend-verification");
      setResent(true);
      setMessage("A new verification link has been sent to your email.");
    } catch (e: any) {
      setMessage(e.message || "Failed to resend verification email.");
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-950 px-4">
      <div className="max-w-md w-full bg-gray-900 rounded-lg border border-gray-700 p-8 text-center space-y-4">
        <h1 className="text-2xl font-bold text-white">Email Verification</h1>

        {status === "verifying" && (
          <div className="text-gray-400">Verifying your email...</div>
        )}

        {status === "done" && (
          <div className="space-y-4">
            <div className="bg-green-900/30 border border-green-700 text-green-300 px-4 py-3 rounded">
              {message}
            </div>
            <a href="/login" className="inline-block text-blue-400 hover:underline">
              Go to Login
            </a>
          </div>
        )}

        {status === "error" && (
          <div className="space-y-4">
            <div className="bg-red-900/30 border border-red-700 text-red-300 px-4 py-3 rounded">
              {message}
            </div>
            <button
              onClick={() => setStatus("resend")}
              className="text-blue-400 hover:underline"
            >
              Request a new verification link
            </button>
          </div>
        )}

        {status === "resend" && (
          <div className="space-y-4">
            <p className="text-gray-400">
              Check your inbox for the verification email, or request a new one:
            </p>
            {resent ? (
              <div className="bg-green-900/30 border border-green-700 text-green-300 px-4 py-3 rounded">
                {message}
              </div>
            ) : (
              <button
                onClick={resendVerification}
                className="px-6 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded"
              >
                Resend Verification Email
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
