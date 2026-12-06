import { useState } from "react";
import { api } from "../api";

const STEPS = ["welcome", "org", "role", "complete"] as const;

export default function Onboarding() {
  const [step, setStep] = useState<(typeof STEPS)[number]>("welcome");
  const [orgName, setOrgName] = useState("");
  const [orgSlug, setOrgSlug] = useState("");
  const [selectedRole, setSelectedRole] = useState("MALWARE_ANALYST");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function createOrg() {
    if (!orgName.trim()) return;
    setLoading(true);
    setError("");
    try {
      await api.post("/saas/org/create", { name: orgName, slug: orgSlug || orgName.toLowerCase().replace(/\s+/g, "-") });
      setStep("role");
    } catch (e: any) {
      setError(e.message || "Failed to create organization");
    } finally {
      setLoading(false);
    }
  }

  async function finishOnboarding() {
    setLoading(true);
    setError("");
    try {
      await api.post("/saas/org/onboarding/complete", { role: selectedRole });
      setStep("complete");
    } catch (e: any) {
      setError(e.message || "Failed to complete onboarding");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-950 px-4">
      <div className="max-w-lg w-full bg-gray-900 rounded-lg border border-gray-700 p-8 space-y-6">
        {error && (
          <div className="bg-red-900/30 border border-red-700 text-red-300 px-4 py-3 rounded text-sm">
            {error}
          </div>
        )}

        {/* Step indicators */}
        <div className="flex justify-center gap-2">
          {STEPS.map((s, i) => (
            <div
              key={s}
              className={`w-2 h-2 rounded-full ${
                STEPS.indexOf(step) >= i ? "bg-blue-500" : "bg-gray-600"
              }`}
            />
          ))}
        </div>

        {step === "welcome" && (
          <div className="text-center space-y-4">
            <h1 className="text-3xl font-bold text-white">Welcome to SMAHG XDR-DFIR</h1>
            <p className="text-gray-400">
              Enterprise malware intelligence &amp; digital forensics platform.
              Let's get you set up in just a few steps.
            </p>
            <button
              onClick={() => setStep("org")}
              className="px-6 py-3 bg-blue-600 hover:bg-blue-700 text-white rounded-lg font-medium"
            >
              Get Started
            </button>
          </div>
        )}

        {step === "org" && (
          <div className="space-y-4">
            <h2 className="text-xl font-semibold text-white">Create Your Organization</h2>
            <p className="text-gray-400 text-sm">
              Organizations group your team, samples, and detection rules.
            </p>
            <div>
              <label className="block text-sm text-gray-400 mb-1">Organization Name</label>
              <input
                type="text"
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                placeholder="Acme Security Team"
                className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded text-white"
              />
            </div>
            <div>
              <label className="block text-sm text-gray-400 mb-1">Slug (optional)</label>
              <input
                type="text"
                value={orgSlug}
                onChange={(e) => setOrgSlug(e.target.value)}
                placeholder="acme-security"
                className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded text-white"
              />
            </div>
            <button
              onClick={createOrg}
              disabled={loading || !orgName.trim()}
              className="w-full px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded disabled:opacity-50"
            >
              {loading ? "Creating..." : "Create Organization"}
            </button>
          </div>
        )}

        {step === "role" && (
          <div className="space-y-4">
            <h2 className="text-xl font-semibold text-white">Select Your Role</h2>
            <p className="text-gray-400 text-sm">
              Your role determines what actions you can perform on the platform.
            </p>
            <div className="space-y-2">
              {[
                { value: "MALWARE_ANALYST", label: "Malware Analyst", desc: "Analyze samples and run sandbox detonations" },
                { value: "DFIR_ANALYST", label: "DFIR Analyst", desc: "Manage cases, evidence, and investigations" },
                { value: "SOC_MANAGER", label: "SOC Manager", desc: "Full access to all platform features" },
                { value: "VIEWER", label: "Viewer", desc: "Read-only access to dashboards and reports" },
              ].map((r) => (
                <label
                  key={r.value}
                  className={`block p-3 rounded border cursor-pointer transition-colors ${
                    selectedRole === r.value
                      ? "border-blue-500 bg-blue-900/20"
                      : "border-gray-700 hover:border-gray-500"
                  }`}
                >
                  <input
                    type="radio"
                    name="role"
                    value={r.value}
                    checked={selectedRole === r.value}
                    onChange={(e) => setSelectedRole(e.target.value)}
                    className="hidden"
                  />
                  <div className="font-medium text-white">{r.label}</div>
                  <div className="text-sm text-gray-400">{r.desc}</div>
                </label>
              ))}
            </div>
            <button
              onClick={finishOnboarding}
              disabled={loading}
              className="w-full px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded disabled:opacity-50"
            >
              {loading ? "Setting up..." : "Continue"}
            </button>
          </div>
        )}

        {step === "complete" && (
          <div className="text-center space-y-4">
            <div className="text-4xl">✓</div>
            <h2 className="text-xl font-semibold text-white">You're All Set!</h2>
            <p className="text-gray-400">
              Your organization is ready. Start by uploading a sample or exploring the dashboard.
            </p>
            <a
              href="/"
              className="inline-block px-6 py-3 bg-blue-600 hover:bg-blue-700 text-white rounded-lg font-medium"
            >
              Go to Dashboard
            </a>
          </div>
        )}
      </div>
    </div>
  );
}
