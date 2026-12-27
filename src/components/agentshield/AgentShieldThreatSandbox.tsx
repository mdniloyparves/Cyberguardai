import { useState } from 'react';
import { AlertTriangle, FlaskConical, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import {
  AGENT_SHIELD_SANDBOX_PRESETS,
  runAgentSandboxSimulation,
  type AgentSandboxResult,
} from '../../../shared/agentShield';

export function AgentShieldThreatSandbox() {
  const [payload, setPayload] = useState(AGENT_SHIELD_SANDBOX_PRESETS[0].payload);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<AgentSandboxResult | null>(() =>
    runAgentSandboxSimulation(AGENT_SHIELD_SANDBOX_PRESETS[0].payload),
  );

  const runTest = (inputText: string) => {
    setRunning(true);
    window.setTimeout(() => {
      setResult(runAgentSandboxSimulation(inputText));
      setRunning(false);
    }, 220);
  };

  const handleSelectPreset = (presetPayload: string) => {
    setPayload(presetPayload);
    runTest(presetPayload);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runTest(payload);
  };

  return (
    <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
      <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <FlaskConical className="w-5 h-5 text-cyan-400" />
          <div>
            <h2 className="text-base font-semibold text-white">
              Interactive Threat Sandbox <span className="text-xs font-normal text-cyan-300">(Try Demo)</span>
            </h2>
            <p className="text-xs text-slate-400">
              Simulate a prompt injection, personal data leak, or unsafe tool call and see AgentShield intercept it in real time.
            </p>
          </div>
        </div>
        <span className="text-[11px] font-mono text-slate-400">
          Zero quota used · runs safely in browser
        </span>
      </div>

      <div className="p-6 space-y-5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-slate-400 mr-1">Try an attack sample:</span>
          {AGENT_SHIELD_SANDBOX_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => handleSelectPreset(preset.payload)}
              className={`px-3 py-1.5 text-xs rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
                payload === preset.payload
                  ? 'bg-cyan-600/20 border-cyan-500/60 text-cyan-200'
                  : 'bg-[#070e1c] border-[#1e304d] text-slate-300 hover:border-cyan-500/40'
              }`}
            >
              {preset.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          <textarea
            rows={3}
            maxLength={4000}
            value={payload}
            onChange={(e) => setPayload(e.target.value)}
            placeholder="Type or paste a prompt, outbound response, or tool payload to test..."
            className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-lg text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
          />
          <div className="flex items-center justify-end">
            <button
              type="submit"
              disabled={running || !payload.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{running ? 'Intercepting...' : 'Run Intercept Test'}</span>
            </button>
          </div>
        </form>

        {result && (
          <div
            className={`p-4 rounded-lg border space-y-4 ${
              result.verdict === 'BLOCKED'
                ? 'bg-red-950/25 border-red-700/60'
                : result.verdict === 'REVIEW'
                  ? 'bg-amber-950/25 border-amber-700/60'
                  : 'bg-emerald-950/25 border-emerald-700/60'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                {result.verdict === 'BLOCKED' ? (
                  <ShieldAlert className="w-5 h-5 text-red-400 shrink-0" />
                ) : result.verdict === 'REVIEW' ? (
                  <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0" />
                ) : (
                  <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
                )}
                <div>
                  <p
                    className={`text-sm font-semibold ${
                      result.verdict === 'BLOCKED'
                        ? 'text-red-300'
                        : result.verdict === 'REVIEW'
                          ? 'text-amber-300'
                          : 'text-emerald-300'
                    }`}
                  >
                    {result.verdict === 'BLOCKED'
                      ? 'INTERCEPTED & BLOCKED'
                      : result.verdict === 'REVIEW'
                        ? 'FLAGGED FOR REVIEW'
                        : 'ALLOWED SAFELY'}
                  </p>
                  <p className="text-xs text-slate-300 mt-0.5">{result.explanation}</p>
                </div>
              </div>

              <div className="text-right">
                <p className="text-[11px] text-slate-400">Risk Score</p>
                <p className="text-xl font-mono font-semibold text-white tabular-nums">
                  {result.riskScore}/100
                </p>
              </div>
            </div>

            {result.matchedRules.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {result.matchedRules.map((rule) => (
                  <span
                    key={rule.id}
                    className="px-2.5 py-1 text-[11px] font-mono bg-[#050a14]/80 border border-[#243859] rounded text-slate-200"
                  >
                    {rule.id}: {rule.label}
                  </span>
                ))}
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
              <div className="p-3 bg-[#050a14]/70 border border-[#1a2b47] rounded-md space-y-1">
                <p className="text-[11px] font-medium text-slate-400">Redacted Payload Preview</p>
                <p className="font-mono text-slate-200 break-words">{result.redactedPayload}</p>
              </div>
              <div className="p-3 bg-[#050a14]/70 border border-[#1a2b47] rounded-md space-y-1">
                <p className="text-[11px] font-medium text-slate-400">Recommended Safeguard</p>
                <p className="text-slate-200">{result.remediation}</p>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
