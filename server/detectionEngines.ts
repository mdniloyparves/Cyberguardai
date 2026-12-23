import type {
  IndicatorFinding,
  MalwareStaticAnalysisResult,
  RiskLevel,
  ThreatIntelLookupResponse,
} from '../shared/types.ts';
import {
  computeFileHashes,
  computeShannonEntropy,
  detectFileFormat,
  extractStaticArtifacts,
  inspectImageHeader,
  inspectVideoHeader,
  sanitizeUploadedFileName,
} from './fileSecurity.ts';
import { DEFAULT_MODEL, getGeminiClient, isGeminiConfigured } from './gemini.ts';
import { getThreatIntelProvidersStatus, lookupThreatIndicator } from './threatIntel.ts';

export async function runMalwareStaticAnalysis(input: {
  buffer: Buffer;
  fileName: string;
  declaredMimeType: string;
}): Promise<MalwareStaticAnalysisResult> {
  const safeName = sanitizeUploadedFileName(input.fileName);
  const hashes = computeFileHashes(input.buffer);
  const format = detectFileFormat(input.buffer, safeName);
  const entropy = computeShannonEntropy(input.buffer);
  const highEntropyPacked = entropy >= 7.2 && (format.category === 'executable' || format.category === 'archive' || format.category === 'script' || format.category === 'unknown');
  const artifacts = extractStaticArtifacts(input.buffer);

  const indicators: IndicatorFinding[] = [];
  let weight = 0;

  if (format.extensionMismatch && format.mismatchDetail) {
    weight += 4;
    indicators.push({
      label: 'File extension / magic-byte mismatch',
      detail: format.mismatchDetail,
      severity: 'critical',
    });
  }

  if (format.category === 'executable') {
    weight += 2;
    indicators.push({
      label: 'Native executable binary header',
      detail: `Detected ${format.detectedType}. Unverified executables carry elevated risk if sourced externally.`,
      severity: 'medium',
    });
  }

  if (format.category === 'script') {
    weight += 2;
    indicators.push({
      label: 'Executable script content detected',
      detail: 'File header indicates runnable script syntax. Never execute untrusted scripts outside an isolated sandbox.',
      severity: 'medium',
    });
  }

  if (highEntropyPacked) {
    weight += 2;
    indicators.push({
      label: `High byte entropy (${entropy} bits/byte)`,
      detail: 'High entropy often indicates packing, compression, or encryption used to obscure payload contents.',
      severity: 'high',
    });
  }

  if (artifacts.suspiciousStrings.length > 0) {
    weight += Math.min(4, artifacts.suspiciousStrings.length);
    indicators.push({
      label: `Suspicious behavioral strings (${artifacts.suspiciousStrings.length})`,
      detail: artifacts.suspiciousStrings.slice(0, 3).join(' | ').slice(0, 360),
      severity: artifacts.suspiciousStrings.length >= 3 ? 'high' : 'medium',
    });
  }

  if (artifacts.extractedUrls.length > 0) {
    indicators.push({
      label: `Embedded URL strings (${artifacts.extractedUrls.length})`,
      detail: `Static extraction found embedded links: ${artifacts.extractedUrls.slice(0, 3).join(', ').slice(0, 280)}`,
      severity: 'low',
    });
  }

  // Optional live hash lookup (only if providers supporting hashes are configured)
  const tiStatus = getThreatIntelProvidersStatus();
  const hasHashProvider = tiStatus.providers.some(
    (p) => p.configured && p.supportedTypes.includes('hash'),
  );
  let threatIntel: ThreatIntelLookupResponse | null = null;
  if (hasHashProvider) {
    threatIntel = await lookupThreatIndicator(hashes.sha256);
    if (threatIntel.overallVerdict === 'malicious') {
      weight += 6;
      indicators.push({
        label: 'Live threat intelligence hash match',
        detail: threatIntel.summary,
        severity: 'critical',
      });
    } else if (threatIntel.overallVerdict === 'suspicious') {
      weight += 3;
      indicators.push({
        label: 'Suspicious threat intelligence hash signal',
        detail: threatIntel.summary,
        severity: 'high',
      });
    }
  }

  if (indicators.length === 0) {
    indicators.push({
      label: 'No deterministic static red flags detected',
      detail: 'Magic bytes, entropy, and printable string rules found no immediate static anomalies. This does NOT prove the file is malware-free.',
      severity: 'info',
    });
  }

  let riskLevel: RiskLevel = 'inconclusive';
  if (weight >= 6) riskLevel = 'critical';
  else if (weight >= 4) riskLevel = 'high';
  else if (weight >= 2) riskLevel = 'medium';
  else if (threatIntel?.liveLookupPerformed && threatIntel.overallVerdict === 'clean') riskLevel = 'low';
  else riskLevel = 'inconclusive';

  // Optional preliminary Gemini triage (strictly separated, structured JSON, store: false)
  let aiAssessment: MalwareStaticAnalysisResult['aiAssessment'] = {
    executed: false,
    sourceLabel: 'Gemini AI Preliminary Triage (Not Executed)',
    summary: isGeminiConfigured()
      ? 'No AI triage summary returned.'
      : 'GEMINI_API_KEY is not configured; only deterministic static analysis ran.',
  };

  const client = getGeminiClient();
  if (client && isGeminiConfigured()) {
    try {
      const prompt = JSON.stringify({
        fileName: safeName,
        detectedFileType: format.detectedType,
        extensionMismatch: format.extensionMismatch,
        fileSize: input.buffer.length,
        entropy,
        highEntropyPacked,
        suspiciousStringCount: artifacts.suspiciousStrings.length,
        sampleStrings: artifacts.suspiciousStrings.slice(0, 6),
        embeddedUrlCount: artifacts.extractedUrls.length,
        threatIntelVerdict: threatIntel?.overallVerdict ?? 'unverified',
      });

      const interaction = await client.interactions.create({
        model: DEFAULT_MODEL,
        system_instruction:
          'You are a defensive malware triage analyst. Summarize strictly the provided static indicators in 2-3 clear sentences. Never claim a file is definitively clean or definitively malware without sandbox/AV execution.',
        input: prompt,
        store: false,
      });

      const text = (interaction.output_text || '').trim().slice(0, 900);
      if (text) {
        aiAssessment = {
          executed: true,
          sourceLabel: 'AI Preliminary Static Triage (Non-Verdict)',
          summary: text,
        };
      }
    } catch {
      aiAssessment = {
        executed: false,
        sourceLabel: 'Gemini AI Preliminary Triage (Unavailable)',
        summary: 'AI commentary could not be generated; deterministic static findings remain valid.',
      };
    }
  }

  const recommendations: string[] = [];
  if (riskLevel === 'critical' || riskLevel === 'high') {
    recommendations.push('Do not open or execute this file on a corporate or personal workstation.');
    recommendations.push('Quarantine the file and submit its SHA-256 hash to your SOC/EDR platform.');
  } else {
    recommendations.push('Detonate unknown executables, macros, or archives only inside an isolated sandbox before trusting.');
  }
  if (!hasHashProvider) {
    recommendations.push('Configure VIRUSTOTAL_API_KEY or MALWAREBAZAAR_AUTH_KEY to enable live SHA-256 reputation lookups.');
  }

  return {
    fileName: safeName,
    declaredMimeType: input.declaredMimeType || 'application/octet-stream',
    detectedFileType: format.detectedType,
    extensionMismatch: format.extensionMismatch,
    fileSize: input.buffer.length,
    hashes,
    entropy,
    highEntropyPacked,
    suspiciousStrings: artifacts.suspiciousStrings,
    extractedUrls: artifacts.extractedUrls,
    extractedIps: artifacts.extractedIps,
    riskLevel,
    engineProvenance:
      threatIntel?.liveLookupPerformed ? 'live_threat_intel' : 'deterministic_static',
    indicators,
    threatIntel,
    aiAssessment,
    recommendations,
    limitations:
      'Files are processed strictly in memory and never executed or written to disk. Static triage cannot detect heavily obfuscated, encrypted, or zero-day payloads without dynamic sandbox analysis.',
  };
}

export async function enrichUrlScanWithThreatIntel(
  submittedUrl: string,
  hostname: string,
  syntaxValid: boolean,
): Promise<ThreatIntelLookupResponse | null> {
  if (!syntaxValid || !hostname) return null;
  try {
    const tiStatus = getThreatIntelProvidersStatus();
    if (!tiStatus.anyConfigured) return null;
    return await lookupThreatIndicator(submittedUrl);
  } catch {
    return null;
  }
}

export function extractImageForensicSummary(buffer: Buffer) {
  return inspectImageHeader(buffer);
}

export function extractVideoForensicSummary(buffer: Buffer) {
  return inspectVideoHeader(buffer);
}
