import { jsPDF } from 'jspdf';
import {
  getCompliancePassRate,
  type VibeCodeScanHistoryEntry,
} from '../../shared/vibeCode';

function safeSlug(input: string): string {
  return (
    input
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')
      .slice(0, 40) || 'report'
  );
}

function formatUtc(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function riskLabelForScore(score: number): { label: string; rgb: [number, number, number] } {
  if (score >= 85) return { label: 'LOW RISK', rgb: [16, 185, 129] };
  if (score >= 60) return { label: 'MODERATE RISK', rgb: [245, 158, 11] };
  return { label: 'HIGH / CRITICAL RISK', rgb: [239, 68, 68] };
}

function drawFooter(doc: jsPDF, margin: number): void {
  const totalPages = doc.getNumberOfPages();
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  for (let p = 1; p <= totalPages; p += 1) {
    doc.setPage(p);
    doc.setDrawColor(226, 232, 240);
    doc.line(margin, pageHeight - 36, pageWidth - margin, pageHeight - 36);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(
      'CyberGuard AI — Vibe-Code Maintenance & Security  |  Secrets redacted automatically',
      margin,
      pageHeight - 22,
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - margin, pageHeight - 22, {
      align: 'right',
    });
  }
}

export function exportVibeCodeScanReportPdf(
  entry: VibeCodeScanHistoryEntry,
  options?: { workspaceLabel?: string },
): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const margin = 44;
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const contentWidth = pageWidth - margin * 2;
  let y = 0;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 54) {
      doc.addPage();
      y = 48;
    }
  };

  // Header band
  doc.setFillColor(10, 18, 34);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setFillColor(6, 182, 212);
  doc.rect(0, 86, pageWidth, 3, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('Vibe-Code Security — Compliance & Vulnerability Report', margin, 40);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(165, 243, 252);
  doc.text(
    `Source: ${entry.sourceLabel}  |  Generated: ${formatUtc(entry.scannedAtIso)}`,
    margin,
    60,
  );
  if (options?.workspaceLabel) {
    doc.text(`Workspace: ${options.workspaceLabel}`, margin, 74);
  }

  y = 114;

  // KPI strip
  const risk = riskLabelForScore(entry.score);
  const passRate = getCompliancePassRate(entry.complianceControls);
  const crit = entry.findings.filter((f) => f.severity === 'critical').length;
  const high = entry.findings.filter((f) => f.severity === 'high').length;
  const med = entry.findings.filter((f) => f.severity === 'medium').length;
  const low = entry.findings.filter((f) => f.severity === 'low').length;

  const cardWidth = (contentWidth - 24) / 4;
  const cards: Array<{ label: string; value: string; sub: string; rgb: [number, number, number] }> = [
    {
      label: 'SECURITY SCORE',
      value: `${entry.score}/100`,
      sub: entry.patchesApplied > 0 ? `Up from ${entry.initialScore}/100` : risk.label,
      rgb: risk.rgb,
    },
    {
      label: 'OPEN FINDINGS',
      value: String(entry.findings.length),
      sub: `${crit} crit · ${high} high · ${med} med · ${low} low`,
      rgb: entry.findings.length > 0 ? [239, 68, 68] : [16, 185, 129],
    },
    {
      label: 'COMPLIANCE PASS',
      value: `${passRate}%`,
      sub: `${entry.complianceControls.filter((c) => c.status === 'pass').length}/${entry.complianceControls.length} controls`,
      rgb: passRate >= 85 ? [16, 185, 129] : [245, 158, 11],
    },
    {
      label: 'PATCHES APPLIED',
      value: String(entry.patchesApplied),
      sub: `${entry.linesScanned.toLocaleString()} lines scanned`,
      rgb: [6, 182, 212],
    },
  ];

  cards.forEach((card, idx) => {
    const x = margin + idx * (cardWidth + 8);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.roundedRect(x, y, cardWidth, 58, 4, 4, 'FD');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(card.label, x + 10, y + 16);

    doc.setFontSize(14);
    doc.setTextColor(card.rgb[0], card.rgb[1], card.rgb[2]);
    doc.text(card.value, x + 10, y + 36);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(71, 85, 105);
    doc.text(doc.splitTextToSize(card.sub, cardWidth - 18)[0] || '', x + 10, y + 50);
  });

  y += 80;

  // Compliance Framework Matrix
  ensureSpace(40);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('1. Compliance Framework Mapping', margin, y);
  y += 16;

  // Table header
  doc.setFillColor(15, 23, 42);
  doc.rect(margin, y, contentWidth, 20, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(255, 255, 255);
  doc.text('Framework', margin + 8, y + 13);
  doc.text('Control', margin + 126, y + 13);
  doc.text('Description', margin + 206, y + 13);
  doc.text('Status', margin + contentWidth - 46, y + 13);
  y += 20;

  entry.complianceControls.forEach((ctrl, idx) => {
    const titleLines = doc.splitTextToSize(ctrl.controlTitle, contentWidth - 268);
    const rowH = Math.max(20, titleLines.length * 11 + 8);
    ensureSpace(rowH + 6);
    if (idx % 2 === 1) {
      doc.setFillColor(248, 250, 252);
      doc.rect(margin, y, contentWidth, rowH, 'F');
    }
    doc.setDrawColor(226, 232, 240);
    doc.line(margin, y + rowH, margin + contentWidth, y + rowH);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(30, 41, 59);
    doc.text(ctrl.frameworkName, margin + 8, y + 13);
    doc.setFont('courier', 'normal');
    doc.text(ctrl.controlId, margin + 126, y + 13);
    doc.setFont('helvetica', 'normal');
    doc.text(titleLines, margin + 206, y + 13);

    doc.setFont('helvetica', 'bold');
    if (ctrl.status === 'pass') {
      doc.setTextColor(5, 150, 105);
      doc.text('PASS', margin + contentWidth - 46, y + 13);
    } else {
      doc.setTextColor(220, 38, 38);
      doc.text('FAIL', margin + contentWidth - 46, y + 13);
    }
    y += rowH;
  });

  y += 24;

  // Vulnerability Findings
  ensureSpace(40);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('2. Detected Vulnerabilities & Remediation', margin, y);
  y += 16;

  if (entry.findings.length === 0) {
    doc.setFillColor(236, 253, 245);
    doc.setDrawColor(16, 185, 129);
    doc.roundedRect(margin, y, contentWidth, 38, 4, 4, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(6, 95, 70);
    doc.text('All static security checks passed — no open vulnerabilities detected.', margin + 14, y + 23);
    y += 52;
  } else {
    entry.findings.forEach((f, idx) => {
      const descLines = doc.splitTextToSize(f.description, contentWidth - 24);
      const fixLines = doc.splitTextToSize(`Remediation: ${f.explanation}`, contentWidth - 24);
      const snippetLines = f.redactedSnippet
        ? doc.splitTextToSize(`Snippet (redacted): ${f.redactedSnippet}`, contentWidth - 24)
        : [];
      const blockH = 28 + descLines.length * 11 + fixLines.length * 11 + snippetLines.length * 10 + 18;
      ensureSpace(blockH + 8);

      doc.setFillColor(255, 255, 255);
      doc.setDrawColor(203, 213, 225);
      doc.roundedRect(margin, y, contentWidth, blockH, 4, 4, 'FD');

      const sevRgb: [number, number, number] =
        f.severity === 'critical'
          ? [220, 38, 38]
          : f.severity === 'high'
            ? [217, 119, 6]
            : [8, 145, 178];
      doc.setFillColor(sevRgb[0], sevRgb[1], sevRgb[2]);
      doc.rect(margin, y, 4, blockH, 'F');

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.5);
      doc.setTextColor(15, 23, 42);
      doc.text(`${idx + 1}. ${f.title}`, margin + 14, y + 16);

      doc.setFont('courier', 'bold');
      doc.setFontSize(8);
      doc.setTextColor(sevRgb[0], sevRgb[1], sevRgb[2]);
      doc.text(
        `${f.severity.toUpperCase()}  |  ${f.ruleId}  |  ${f.cwe}  |  Line ${f.lineNumber}  |  ${f.category}`,
        margin + 14,
        y + 28,
      );

      let innerY = y + 42;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(51, 65, 85);
      doc.text(descLines, margin + 14, innerY);
      innerY += descLines.length * 11 + 4;

      if (snippetLines.length > 0) {
        doc.setFont('courier', 'normal');
        doc.setFontSize(7.5);
        doc.setTextColor(100, 116, 139);
        doc.text(snippetLines, margin + 14, innerY);
        innerY += snippetLines.length * 10 + 4;
      }

      doc.setFont('helvetica', 'italic');
      doc.setFontSize(8.5);
      doc.setTextColor(6, 95, 70);
      doc.text(fixLines, margin + 14, innerY);

      y += blockH + 10;
    });
  }

  // Disclaimer
  ensureSpace(44);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(100, 116, 139);
  const noteLines = doc.splitTextToSize(
    'Methodology & Scope: Static rule checks run deterministically in the browser without executing submitted code. Secret values are automatically redacted prior to report export. This report assists engineering triage and does not constitute formal legal or regulatory certification.',
    contentWidth,
  );
  doc.text(noteLines, margin, y + 6);

  drawFooter(doc, margin);
  doc.save(`vibecode-compliance-${safeSlug(entry.sourceLabel)}-${entry.scannedAtIso.slice(0, 10)}.pdf`);
}

export function exportVibeCodeHistorySummaryPdf(
  entries: ReadonlyArray<VibeCodeScanHistoryEntry>,
  options?: { workspaceLabel?: string },
): void {
  if (!entries.length) return;
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const margin = 44;
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const contentWidth = pageWidth - margin * 2;

  const ensureSpace = (needed: number, currentY: { val: number }) => {
    if (currentY.val + needed > pageHeight - 54) {
      doc.addPage();
      currentY.val = 48;
    }
  };

  doc.setFillColor(10, 18, 34);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setFillColor(6, 182, 212);
  doc.rect(0, 86, pageWidth, 3, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('Vibe-Code Security — Scan History Compliance Summary', margin, 40);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(165, 243, 252);
  doc.text(
    `Total Scans: ${entries.length}  |  Generated: ${formatUtc(new Date().toISOString())}${options?.workspaceLabel ? `  |  ${options.workspaceLabel}` : ''}`,
    margin,
    60,
  );

  const avgScore = Math.round(
    entries.reduce((sum, e) => sum + e.score, 0) / entries.length,
  );
  const totalFindings = entries.reduce((sum, e) => sum + e.findings.length, 0);
  const totalPatches = entries.reduce((sum, e) => sum + e.patchesApplied, 0);
  const avgCompliance = Math.round(
    entries.reduce((sum, e) => sum + getCompliancePassRate(e.complianceControls), 0) / entries.length,
  );

  const y = { val: 114 };
  const cardWidth = (contentWidth - 24) / 4;
  [
    { label: 'SCANS RECORDED', value: String(entries.length) },
    { label: 'AVG SECURITY SCORE', value: `${avgScore}/100` },
    { label: 'AVG COMPLIANCE', value: `${avgCompliance}%` },
    { label: 'PATCHES APPLIED', value: `${totalPatches} (${totalFindings} open)` },
  ].forEach((c, idx) => {
    const x = margin + idx * (cardWidth + 8);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.roundedRect(x, y.val, cardWidth, 52, 4, 4, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(c.label, x + 10, y.val + 17);
    doc.setFontSize(13);
    doc.setTextColor(15, 23, 42);
    doc.text(c.value, x + 10, y.val + 38);
  });

  y.val += 76;

  doc.setFillColor(15, 23, 42);
  doc.rect(margin, y.val, contentWidth, 20, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(255, 255, 255);
  doc.text('Timestamp (UTC)', margin + 8, y.val + 13);
  doc.text('Source', margin + 120, y.val + 13);
  doc.text('Score', margin + 300, y.val + 13);
  doc.text('Open', margin + 365, y.val + 13);
  doc.text('Patched', margin + 410, y.val + 13);
  doc.text('Compliance', margin + contentWidth - 54, y.val + 13);
  y.val += 20;

  entries.forEach((entry, idx) => {
    ensureSpace(22, y);
    if (idx % 2 === 1) {
      doc.setFillColor(248, 250, 252);
      doc.rect(margin, y.val, contentWidth, 20, 'F');
    }
    doc.setDrawColor(226, 232, 240);
    doc.line(margin, y.val + 20, margin + contentWidth, y.val + 20);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(30, 41, 59);
    doc.text(formatUtc(entry.scannedAtIso).slice(0, 16), margin + 8, y.val + 13);
    doc.text(entry.sourceLabel.slice(0, 34), margin + 120, y.val + 13);
    doc.setFont('courier', 'bold');
    doc.text(`${entry.score}/100`, margin + 300, y.val + 13);
    doc.setFont('courier', 'normal');
    doc.text(String(entry.findings.length), margin + 365, y.val + 13);
    doc.text(String(entry.patchesApplied), margin + 410, y.val + 13);
    doc.text(`${getCompliancePassRate(entry.complianceControls)}%`, margin + contentWidth - 54, y.val + 13);
    y.val += 20;
  });

  drawFooter(doc, margin);
  doc.save(`vibecode-scan-history-report-${new Date().toISOString().slice(0, 10)}.pdf`);
}
