import { jsPDF } from 'jspdf';
import {
  BOTBLOCKER_RULE_CATALOG,
  type BotBlockerReportInput,
} from '../../shared/botBlocker';

export function exportBotBlockerReportPdf(input: BotBlockerReportInput): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 40;
  const maxWidth = pageWidth - margin * 2;
  const activeRulesCount = Object.values(input.rules).filter(Boolean).length;
  const blockedPct = ((input.totalBlocked / Math.max(1, input.totalInspected)) * 100).toFixed(1);

  const ensureSpace = (neededHeight: number, currentY: number): number => {
    if (currentY + neededHeight > pageHeight - 48) {
      doc.addPage();
      return 48;
    }
    return currentY;
  };

  // Dark BotBlocker header bar (#090D16 with cyan accent)
  doc.setFillColor(9, 13, 22);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setFillColor(6, 182, 212);
  doc.rect(0, 86, pageWidth, 2, 'F');

  doc.setTextColor(6, 182, 212);
  doc.setFontSize(9.5);
  doc.text('CYBERGUARD AI  •  BOTBLOCKER AI', margin, 29);
  doc.setTextColor(255, 255, 255);
  doc.setFontSize(17);
  doc.text('Threat Intelligence & Traffic Report', margin, 54);
  doc.setTextColor(148, 163, 184);
  doc.setFontSize(8.5);
  doc.text(
    `Plan: ${input.planLabel}   •   Generated: ${input.generatedAtIso.slice(0, 19).replace('T', ' ')} UTC`,
    margin,
    73,
  );

  // KPI strip (4 cards)
  let y = 108;
  const cardGap = 10;
  const cardW = (maxWidth - cardGap * 3) / 4;
  const kpis: Array<{ label: string; value: string; sub: string; rgb: [number, number, number] }> = [
    {
      label: 'REQUESTS INSPECTED',
      value: input.totalInspected.toLocaleString(),
      sub: 'Rolling window',
      rgb: [6, 182, 212],
    },
    {
      label: 'BOTS BLOCKED',
      value: input.totalBlocked.toLocaleString(),
      sub: `${blockedPct}% threat share`,
      rgb: [239, 68, 68],
    },
    {
      label: 'ACTIVE AI RULES',
      value: `${activeRulesCount} / ${BOTBLOCKER_RULE_CATALOG.length}`,
      sub: 'Behavioral shields',
      rgb: [16, 185, 129],
    },
    {
      label: 'AVG THREAT SCORE',
      value: `${input.avgThreatScore} / 100`,
      sub: 'Risk confidence',
      rgb: [245, 158, 11],
    },
  ];

  kpis.forEach((kpi, idx) => {
    const x = margin + idx * (cardW + cardGap);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.7);
    doc.roundedRect(x, y, cardW, 60, 5, 5, 'FD');
    doc.setFillColor(...kpi.rgb);
    doc.rect(x, y, cardW, 3, 'F');
    doc.setTextColor(100, 116, 139);
    doc.setFontSize(6.5);
    doc.text(kpi.label, x + 9, y + 18);
    doc.setTextColor(15, 23, 42);
    doc.setFontSize(13);
    doc.text(kpi.value, x + 9, y + 37);
    doc.setTextColor(100, 116, 139);
    doc.setFontSize(7);
    doc.text(kpi.sub, x + 9, y + 51);
  });

  y += 82;

  // AI Behavioral Rules Status
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(11);
  doc.text('AI Behavioral Rules Engine', margin, y);
  y += 14;

  const halfW = (maxWidth - 10) / 2;
  BOTBLOCKER_RULE_CATALOG.forEach((rule, idx) => {
    const col = idx % 2;
    const row = Math.floor(idx / 2);
    const rx = margin + col * (halfW + 10);
    const ry = y + row * 28;
    const enabled = input.rules[rule.key];

    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(226, 232, 240);
    doc.roundedRect(rx, ry, halfW, 22, 3, 3, 'FD');
    doc.setTextColor(30, 41, 59);
    doc.setFontSize(7.5);
    doc.text(rule.title.slice(0, 42), rx + 8, ry + 14);
    doc.setTextColor(enabled ? 16 : 220, enabled ? 185 : 38, enabled ? 129 : 38);
    doc.setFontSize(7.5);
    doc.text(enabled ? 'ON' : 'OFF', rx + halfW - 22, ry + 14);
  });

  y += Math.ceil(BOTBLOCKER_RULE_CATALOG.length / 2) * 28 + 18;

  // Traffic Statistics Table
  y = ensureSpace(80, y);
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(11);
  doc.text(`Traffic Statistics (${input.traffic.length} Intervals)`, margin, y);
  y += 10;

  const tCols = [
    { label: 'Time', x: margin + 6 },
    { label: 'Human', x: margin + 78 },
    { label: 'Cred. Stuffing', x: margin + 142 },
    { label: 'Scrapers', x: margin + 228 },
    { label: 'Carding', x: margin + 300 },
    { label: 'DDoS', x: margin + 368 },
    { label: 'Total Bots', x: margin + 432 },
  ];

  doc.setFillColor(17, 24, 39);
  doc.rect(margin, y, maxWidth, 20, 'F');
  doc.setTextColor(226, 232, 240);
  doc.setFontSize(7.5);
  for (const c of tCols) {
    doc.text(c.label, c.x, y + 13);
  }
  y += 20;

  input.traffic.forEach((pt, idx) => {
    y = ensureSpace(20, y);
    if (idx % 2 === 1) {
      doc.setFillColor(248, 250, 252);
      doc.rect(margin, y, maxWidth, 18, 'F');
    }
    doc.setTextColor(51, 65, 85);
    doc.setFontSize(7.5);
    doc.text(String(pt.time), tCols[0].x, y + 12);
    doc.setTextColor(16, 185, 129);
    doc.text(pt.human.toLocaleString(), tCols[1].x, y + 12);
    doc.setTextColor(239, 68, 68);
    doc.text(pt.credentialStuffing.toLocaleString(), tCols[2].x, y + 12);
    doc.setTextColor(6, 182, 212);
    doc.text(pt.scrapers.toLocaleString(), tCols[3].x, y + 12);
    doc.setTextColor(217, 119, 6);
    doc.text(pt.carding.toLocaleString(), tCols[4].x, y + 12);
    doc.setTextColor(100, 116, 139);
    doc.text(pt.ddos.toLocaleString(), tCols[5].x, y + 12);
    doc.setTextColor(15, 23, 42);
    doc.text(pt.totalBots.toLocaleString(), tCols[6].x, y + 12);
    y += 18;
  });

  y += 22;

  // Threat Intelligence & IP Blocking Log
  y = ensureSpace(64, y);
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(11);
  doc.text(`Threat Intelligence & IP Blocking Log (${input.threats.length} Entries)`, margin, y);
  y += 10;

  const ipCols = [
    { label: 'IP Address', x: margin + 6 },
    { label: 'Country', x: margin + 102 },
    { label: 'Bot Type', x: margin + 150 },
    { label: 'Score', x: margin + 244 },
    { label: 'Action', x: margin + 284 },
    { label: 'Endpoint', x: margin + 350 },
    { label: 'Blocked', x: margin + 458 },
  ];

  const drawIpHeader = (atY: number) => {
    doc.setFillColor(17, 24, 39);
    doc.rect(margin, atY, maxWidth, 20, 'F');
    doc.setTextColor(226, 232, 240);
    doc.setFontSize(7.5);
    for (const c of ipCols) {
      doc.text(c.label, c.x, atY + 13);
    }
    return atY + 20;
  };

  y = drawIpHeader(y);

  if (input.threats.length === 0) {
    doc.setTextColor(100, 116, 139);
    doc.setFontSize(8);
    doc.text('No threat intelligence entries matched the current filters.', margin + 8, y + 15);
    y += 24;
  } else {
    input.threats.forEach((row, idx) => {
      if (y + 20 > pageHeight - 48) {
        doc.addPage();
        y = drawIpHeader(48);
      }
      if (idx % 2 === 1) {
        doc.setFillColor(248, 250, 252);
        doc.rect(margin, y, maxWidth, 18, 'F');
      }
      doc.setTextColor(15, 23, 42);
      doc.setFontSize(7.5);
      doc.text(row.ip, ipCols[0].x, y + 12);
      doc.setTextColor(51, 65, 85);
      doc.text(row.countryCode, ipCols[1].x, y + 12);
      doc.text(row.botType.slice(0, 19), ipCols[2].x, y + 12);
      doc.text(String(row.threatScore), ipCols[3].x, y + 12);

      const actionRgb: [number, number, number] =
        row.action === 'Blocked'
          ? [239, 68, 68]
          : row.action === 'Challenged'
            ? [217, 119, 6]
            : [6, 182, 212];
      doc.setTextColor(...actionRgb);
      doc.text(row.action, ipCols[4].x, y + 12);

      doc.setTextColor(71, 85, 105);
      doc.text(row.endpoint.slice(0, 24), ipCols[5].x, y + 12);
      doc.setTextColor(15, 23, 42);
      doc.text(row.requestsBlocked.toLocaleString(), ipCols[6].x, y + 12);
      y += 18;
    });
  }

  // Footer on every page
  const pageCount = doc.getNumberOfPages();
  for (let p = 1; p <= pageCount; p += 1) {
    doc.setPage(p);
    doc.setDrawColor(226, 232, 240);
    doc.line(margin, pageHeight - 32, pageWidth - margin, pageHeight - 32);
    doc.setTextColor(148, 163, 184);
    doc.setFontSize(7.5);
    doc.text(
      'CyberGuard AI — BotBlocker AI Security Report  •  Confidential',
      margin,
      pageHeight - 19,
    );
    doc.text(`Page ${p} of ${pageCount}`, pageWidth - margin - 48, pageHeight - 19);
  }

  const stamp = input.generatedAtIso.slice(0, 10);
  doc.save(`botblocker-threat-report-${stamp}.pdf`);
}
