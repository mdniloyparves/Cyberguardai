import { jsPDF } from 'jspdf';
import type { PhishGuardFinding, PhishGuardVerdict } from '../../shared/phishGuard';

export interface PhishGuardThreatReportInput {
  reportTitle: string;
  target: string;
  verdict: PhishGuardVerdict;
  riskScore: number;
  summary: string;
  engineLabel: string;
  findings: PhishGuardFinding[];
  recommendations: string[];
  scannedAtIso: string;
}

export function exportPhishGuardThreatReportPdf(input: PhishGuardThreatReportInput): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 42;
  const maxWidth = pageWidth - margin * 2;

  // Dark header bar
  doc.setFillColor(5, 10, 20);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setTextColor(34, 211, 238);
  doc.setFontSize(10);
  doc.text('CYBERGUARD AI  •  PHISHGUARD AI', margin, 30);
  doc.setTextColor(255, 255, 255);
  doc.setFontSize(18);
  doc.text(input.reportTitle.slice(0, 56), margin, 56);
  doc.setTextColor(148, 163, 184);
  doc.setFontSize(9);
  doc.text(`Generated: ${input.scannedAtIso.slice(0, 19).replace('T', ' ')} UTC`, margin, 74);

  let y = 118;
  // Verdict box
  const verdictRgb: [number, number, number] =
    input.verdict === 'Malicious'
      ? [220, 38, 38]
      : input.verdict === 'Suspicious'
        ? [217, 119, 6]
        : [16, 185, 129];

  doc.setDrawColor(...verdictRgb);
  doc.setLineWidth(1.2);
  doc.roundedRect(margin, y, maxWidth, 56, 6, 6, 'S');
  doc.setTextColor(...verdictRgb);
  doc.setFontSize(13);
  doc.text(`VERDICT: ${input.verdict.toUpperCase()}  (${input.riskScore}/100 Risk Score)`, margin + 14, y + 24);
  doc.setTextColor(51, 65, 85);
  doc.setFontSize(9);
  doc.text(`Target: ${input.target.slice(0, 95)}`, margin + 14, y + 42);
  y += 74;

  // Summary
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(11);
  doc.text('Executive Summary', margin, y);
  y += 16;
  doc.setTextColor(71, 85, 105);
  doc.setFontSize(9.5);
  const summaryLines = doc.splitTextToSize(input.summary, maxWidth);
  doc.text(summaryLines, margin, y);
  y += summaryLines.length * 13 + 12;

  doc.setFontSize(8.5);
  doc.setTextColor(100, 116, 139);
  doc.text(`Engine: ${input.engineLabel}`, margin, y);
  y += 22;

  // Findings
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(11);
  doc.text(`Detected Indicators (${input.findings.length})`, margin, y);
  y += 16;

  for (const f of input.findings.slice(0, 12)) {
    if (y > 740) {
      doc.addPage();
      y = 50;
    }
    doc.setFontSize(9.5);
    doc.setTextColor(15, 23, 42);
    doc.text(`[${f.severity.toUpperCase()}] ${f.label}`, margin, y);
    y += 13;
    doc.setFontSize(8.5);
    doc.setTextColor(71, 85, 105);
    const detailLines = doc.splitTextToSize(f.detail, maxWidth - 12);
    doc.text(detailLines, margin + 10, y);
    y += detailLines.length * 11 + 8;
  }

  y += 8;
  if (y > 720) {
    doc.addPage();
    y = 50;
  }
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(11);
  doc.text('Recommended Actions', margin, y);
  y += 15;
  doc.setFontSize(9);
  doc.setTextColor(71, 85, 105);
  for (const rec of input.recommendations.slice(0, 8)) {
    const recLines = doc.splitTextToSize(`• ${rec}`, maxWidth - 8);
    doc.text(recLines, margin + 6, y);
    y += recLines.length * 12 + 4;
  }

  doc.setFontSize(8);
  doc.setTextColor(148, 163, 184);
  doc.text(
    'CyberGuard AI — PhishGuard AI downloadable threat report. Always verify high-impact actions out-of-band.',
    margin,
    810,
  );

  const slug = input.target.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 32) || 'report';
  doc.save(`phishguard-report-${slug}-${input.scannedAtIso.slice(0, 10)}.pdf`);
}
