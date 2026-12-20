import { jsPDF } from 'jspdf';
import type { IndicatorFinding } from '../../shared/types';
import { formatTimestamp, type ReportDoc } from './firestoreService';

export function exportReportToPdf(report: ReportDoc): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const margin = 48;
  const pageWidth = doc.internal.pageSize.getWidth();
  const maxWidth = pageWidth - margin * 2;
  let y = 56;

  const ensureSpace = (needed: number) => {
    if (y + needed > doc.internal.pageSize.getHeight() - 56) {
      doc.addPage();
      y = 56;
    }
  };

  // Header band
  doc.setFillColor(10, 18, 34);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('CyberGuard AI — Security Report', margin, 42);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(147, 197, 253);
  doc.text('Detect Threats. Verify Reality. Protect Digital Identity.', margin, 62);

  y = 120;
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  const titleLines = doc.splitTextToSize(report.title, maxWidth);
  doc.text(titleLines, margin, y);
  y += titleLines.length * 18 + 10;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(71, 85, 105);
  doc.text(
    `Report Type: ${report.reportType.replace(/_/g, ' ')}  |  Risk Classification: ${report.riskLevel.toUpperCase()}  |  Generated: ${formatTimestamp(report.createdAt)}`,
    margin,
    y,
  );
  y += 22;

  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, pageWidth - margin, y);
  y += 22;

  // Executive Summary
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Executive Summary', margin, y);
  y += 16;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(51, 65, 85);
  const summaryLines = doc.splitTextToSize(report.executiveSummary, maxWidth);
  ensureSpace(summaryLines.length * 14 + 20);
  doc.text(summaryLines, margin, y);
  y += summaryLines.length * 14 + 18;

  // Findings
  if (report.findings && report.findings.length > 0) {
    ensureSpace(30);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('Indicators & Observations', margin, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.setTextColor(51, 65, 85);

    for (const item of report.findings) {
      const text =
        typeof item === 'string'
          ? `• ${item}`
          : `• [${(item as IndicatorFinding).severity.toUpperCase()}] ${(item as IndicatorFinding).label}: ${(item as IndicatorFinding).detail}`;
      const lines = doc.splitTextToSize(text, maxWidth);
      ensureSpace(lines.length * 14 + 6);
      doc.text(lines, margin, y);
      y += lines.length * 14 + 6;
    }
    y += 10;
  }

  // Recommendations
  if (report.recommendations && report.recommendations.length > 0) {
    ensureSpace(30);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('Recommended Actions', margin, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.setTextColor(51, 65, 85);
    for (const rec of report.recommendations) {
      const lines = doc.splitTextToSize(`• ${rec}`, maxWidth);
      ensureSpace(lines.length * 14 + 6);
      doc.text(lines, margin, y);
      y += lines.length * 14 + 6;
    }
    y += 10;
  }

  // Methodology & Limitations
  ensureSpace(40);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Methodology & Limitations', margin, y);
  y += 16;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(100, 116, 139);
  const limLines = doc.splitTextToSize(report.limitations, maxWidth);
  doc.text(limLines, margin, y);

  const safeSlug = report.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 48);
  doc.save(`cyberguard-report-${safeSlug || report.id}.pdf`);
}
