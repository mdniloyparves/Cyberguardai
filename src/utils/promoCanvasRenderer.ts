import { PROMO_DURATION_SEC, TRANSITION_SEC } from './promoAudioEngine';

export interface PromoChapter {
  id: string;
  label: string;
  start: number;
  end: number;
  mood: 'threat' | 'transition' | 'solution' | 'cta';
}

export const PROMO_CHAPTERS: PromoChapter[] = [
  { id: 'threats', label: '0:00 Threats', start: 0, end: 4, mood: 'threat' },
  { id: 'deepfakes', label: '0:04 Deepfakes', start: 4, end: 8, mood: 'threat' },
  { id: 'tension', label: '0:08 Tension', start: 8, end: 12, mood: 'threat' },
  { id: 'reveal', label: '0:12 Transition', start: 12, end: 17, mood: 'transition' },
  { id: 'scanning', label: '0:17 Scanning', start: 17, end: 22, mood: 'solution' },
  { id: 'shield', label: '0:22 Shield', start: 22, end: 25.3, mood: 'solution' },
  { id: 'cta', label: '0:25 CTA', start: 25.3, end: 30, mood: 'cta' },
];

const W = 1280;
const H = 720;

const clamp01 = (v: number) => Math.max(0, Math.min(1, v));
const easeOutCubic = (x: number) => 1 - Math.pow(1 - clamp01(x), 3);
const easeInOutCubic = (x: number) => {
  const t = clamp01(x);
  return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
};

function pseudoRand(seed: number): number {
  const x = Math.sin(seed * 12.9898 + 78.233) * 43758.5453;
  return x - Math.floor(x);
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
) {
  const radius = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + radius, y);
  ctx.arcTo(x + w, y, x + w, y + h, radius);
  ctx.arcTo(x + w, y + h, x, y + h, radius);
  ctx.arcTo(x, y + h, x, y, radius);
  ctx.arcTo(x, y, x + w, y, radius);
  ctx.closePath();
}

function drawShieldPath(ctx: CanvasRenderingContext2D, cx: number, cy: number, size: number) {
  ctx.beginPath();
  ctx.moveTo(cx, cy - size * 1.08);
  ctx.bezierCurveTo(cx + size * 0.6, cy - size * 0.9, cx + size * 0.95, cy - size * 0.62, cx + size * 0.95, cy - size * 0.52);
  ctx.bezierCurveTo(cx + size * 0.95, cy + size * 0.25, cx + size * 0.55, cy + size * 0.78, cx, cy + size * 1.12);
  ctx.bezierCurveTo(cx - size * 0.55, cy + size * 0.78, cx - size * 0.95, cy + size * 0.25, cx - size * 0.95, cy - size * 0.52);
  ctx.bezierCurveTo(cx - size * 0.95, cy - size * 0.62, cx - size * 0.6, cy - size * 0.9, cx, cy - size * 1.08);
  ctx.closePath();
}

function drawBoldCaption(
  ctx: CanvasRenderingContext2D,
  text: string,
  subtitle: string | null,
  alpha: number,
  theme: 'red' | 'cyan',
  yPos = H - 108,
) {
  if (alpha <= 0.01) return;
  ctx.save();
  ctx.globalAlpha = clamp01(alpha);

  // Subtle dark pill strip for crystal-clear readability
  ctx.font = '800 44px "Inter", "Segoe UI", system-ui, sans-serif';
  const mainWidth = ctx.measureText(text).width;
  const barW = Math.min(W - 100, mainWidth + 88);
  const barH = subtitle ? 112 : 76;
  const barX = (W - barW) / 2;
  const barY = yPos - (subtitle ? 52 : 42);

  drawRoundedRect(ctx, barX, barY, barW, barH, 16);
  ctx.fillStyle = theme === 'red' ? 'rgba(18, 5, 10, 0.76)' : 'rgba(3, 18, 38, 0.78)';
  ctx.fill();
  ctx.lineWidth = 2;
  ctx.strokeStyle = theme === 'red' ? 'rgba(248, 113, 113, 0.55)' : 'rgba(34, 211, 238, 0.68)';
  ctx.stroke();

  // Accent underline bar
  ctx.fillStyle = theme === 'red' ? '#ef4444' : '#22d3ee';
  ctx.fillRect(barX + 24, barY + barH - 4, barW - 48, 3);

  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.shadowColor = theme === 'red' ? 'rgba(239, 68, 68, 0.45)' : 'rgba(34, 211, 238, 0.45)';
  ctx.shadowBlur = 18;
  ctx.fillStyle = '#ffffff';
  ctx.fillText(text, W / 2, subtitle ? yPos - 10 : yPos - 4);

  if (subtitle) {
    ctx.shadowBlur = 0;
    ctx.font = '600 18px "JetBrains Mono", "SFMono-Regular", monospace';
    ctx.fillStyle = theme === 'red' ? '#fca5a5' : '#67e8f9';
    ctx.fillText(subtitle, W / 2, yPos + 30);
  }
  ctx.restore();
}

function drawThreatAct(ctx: CanvasRenderingContext2D, t: number) {
  // Deep moody obsidian-crimson backdrop
  const bg = ctx.createRadialGradient(W / 2, H * 0.46, 60, W / 2, H / 2, W * 0.72);
  const pulse = 0.5 + 0.5 * Math.sin(t * (t > 8 ? 8.5 : 3.2));
  bg.addColorStop(0, `rgba(${68 + pulse * 38}, 10, 18, 1)`);
  bg.addColorStop(0.55, 'rgba(18, 6, 12, 1)');
  bg.addColorStop(1, 'rgba(5, 2, 6, 1)');
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, W, H);

  // Perspective distorted grid
  ctx.save();
  ctx.strokeStyle = `rgba(239, 68, 68, ${0.11 + pulse * 0.08})`;
  ctx.lineWidth = 1;
  const gridShift = (t * 48) % 60;
  for (let x = 0; x <= W; x += 64) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, H);
    ctx.stroke();
  }
  for (let y = -60 + gridShift; y <= H; y += 60) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(W, y);
    ctx.stroke();
  }
  ctx.restore();

  // Falling red telemetry / breach code rain
  ctx.save();
  ctx.font = '500 13px "JetBrains Mono", monospace';
  const tokens = ['SYNTH_FAKE', 'SPOOF_URL', 'ERR_403', 'PHISH_HOOK', 'EXFIL_TRY', 'HASH_FAIL', 'SPOOF_ID', 'ALERT_RED'];
  for (let i = 0; i < 24; i++) {
    const colX = ((i * 57) % W) + 12;
    const speed = 60 + pseudoRand(i + 5) * 110;
    const y = ((t * speed + pseudoRand(i + 1) * H) % (H + 80)) - 40;
    ctx.fillStyle = `rgba(248, 113, 113, ${0.12 + pseudoRand(i + 9) * 0.24})`;
    ctx.fillText(tokens[i % tokens.length], colX, y);
  }
  ctx.restore();

  // Beat 1: Digital Threat Rings & Nodes (0–4s)
  if (t < 4.5) {
    const fade = t < 3.6 ? easeOutCubic(t / 0.8) : 1 - (t - 3.6) / 0.9;
    ctx.save();
    ctx.globalAlpha = clamp01(fade);
    const cx = W / 2;
    const cy = H * 0.43;

    for (let r = 0; r < 4; r++) {
      const rad = ((t * 95 + r * 85) % 340) + 40;
      ctx.beginPath();
      ctx.arc(cx, cy, rad, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(239, 68, 68, ${clamp01(1 - rad / 380) * 0.65})`;
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    // Threat triangle alert emblem
    ctx.beginPath();
    ctx.moveTo(cx, cy - 72);
    ctx.lineTo(cx + 80, cy + 56);
    ctx.lineTo(cx - 80, cy + 56);
    ctx.closePath();
    ctx.strokeStyle = '#ef4444';
    ctx.lineWidth = 4;
    ctx.shadowColor = 'rgba(239, 68, 68, 0.75)';
    ctx.shadowBlur = 24;
    ctx.stroke();
    ctx.shadowBlur = 0;
    ctx.fillStyle = 'rgba(239, 68, 68, 0.14)';
    ctx.fill();

    ctx.fillStyle = '#fecaca';
    ctx.font = '800 58px "Inter", system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('!', cx, cy + 12);

    // Floating alert markers
    const labels = [
      { x: 250, y: 205, txt: 'PHISHING VECTOR DETECTED' },
      { x: 990, y: 230, txt: 'IDENTITY SPOOF ATTEMPT' },
      { x: 270, y: 455, txt: 'SYNTHETIC MEDIA RISK' },
      { x: 980, y: 440, txt: 'CREDENTIAL LURE' },
    ];
    ctx.font = '600 13px "JetBrains Mono", monospace';
    labels.forEach((lbl, idx) => {
      const a = 0.55 + 0.45 * Math.sin(t * 4.5 + idx * 1.4);
      ctx.fillStyle = `rgba(252, 165, 165, ${a})`;
      drawRoundedRect(ctx, lbl.x - 120, lbl.y - 18, 240, 36, 6);
      ctx.fillStyle = 'rgba(42, 8, 14, 0.8)';
      ctx.fill();
      ctx.strokeStyle = `rgba(239, 68, 68, ${a * 0.8})`;
      ctx.lineWidth = 1.2;
      ctx.stroke();
      ctx.fillStyle = `rgba(254, 202, 202, ${a})`;
      ctx.fillText(lbl.txt, lbl.x, lbl.y + 1);
    });
    ctx.restore();
  }

  // Beat 2: Deepfake Biometric Glitch Wireframe (3.7–8.3s)
  if (t >= 3.7 && t < 8.4) {
    const enter = easeOutCubic((t - 3.7) / 0.6);
    const exit = t > 7.6 ? 1 - (t - 7.6) / 0.8 : 1;
    ctx.save();
    ctx.globalAlpha = clamp01(enter * exit);

    const cx = W / 2;
    const cy = H * 0.43;
    const glitch = Math.sin(t * 27) > 0.72 ? (pseudoRand(Math.floor(t * 30)) - 0.5) * 24 : 0;

    // Stylized corrupted biometric frame box
    drawRoundedRect(ctx, cx - 220 + glitch * 0.25, cy - 160, 440, 300, 12);
    ctx.fillStyle = 'rgba(20, 6, 12, 0.88)';
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = 'rgba(248, 113, 113, 0.8)';
    ctx.stroke();

    // Wireframe oval head silhouette + facial landmarks
    const drawFaceMesh = (offsetX: number, color: string) => {
      ctx.save();
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.8;
      ctx.beginPath();
      ctx.ellipse(cx + offsetX, cy - 10, 78, 102, 0, 0, Math.PI * 2);
      ctx.stroke();

      // Grid lines across mesh
      for (let i = -3; i <= 3; i++) {
        ctx.beginPath();
        ctx.ellipse(cx + offsetX, cy - 10, Math.abs(i * 22) + 8, 100, 0, 0, Math.PI * 2);
        ctx.strokeStyle = color;
        ctx.globalAlpha *= 0.65;
        ctx.stroke();
      }
      ctx.restore();

      // Landmark nodes
      const pts = [
        [-30, -32], [30, -32], [0, 0], [-24, 34], [24, 34], [0, 42], [-56, -8], [56, -8],
      ];
      ctx.fillStyle = color;
      pts.forEach(([px, py]) => {
        ctx.beginPath();
        ctx.arc(cx + offsetX + px, cy - 10 + py, 3.5, 0, Math.PI * 2);
        ctx.fill();
      });
    };

    drawFaceMesh(-glitch * 0.6, 'rgba(239, 68, 68, 0.65)');
    drawFaceMesh(glitch * 0.9, 'rgba(255, 255, 255, 0.35)');
    drawFaceMesh(0, 'rgba(248, 113, 113, 0.95)');

    // Glitch horizontal slices
    if (Math.abs(glitch) > 4) {
      ctx.fillStyle = 'rgba(239, 68, 68, 0.32)';
      ctx.fillRect(cx - 210, cy - 35 + glitch, 420, 12);
      ctx.fillStyle = 'rgba(255, 255, 255, 0.2)';
      ctx.fillRect(cx - 190, cy + 28 - glitch * 0.5, 380, 6);
    }

    // Readout tag
    ctx.font = '700 14px "JetBrains Mono", monospace';
    ctx.textAlign = 'left';
    ctx.fillStyle = '#fca5a5';
    ctx.fillText('MEDIA_CHECK: ANOMALY', cx - 200, cy - 134);
    ctx.textAlign = 'right';
    ctx.fillStyle = '#ef4444';
    ctx.fillText('UNVERIFIED', cx + 200, cy - 134);
    ctx.restore();
  }

  // Beat 3: Rising Tension Countdown Ring → Horizon Flash at 12.0s (7.9–12.0s)
  if (t >= 7.9) {
    const p = clamp01((t - 7.9) / 4.1);
    const cx = W / 2;
    const cy = H * 0.45;
    ctx.save();
    for (let i = 0; i < 6; i++) {
      const r = 340 - p * 230 + i * 34 + Math.sin(t * 14 + i) * 6;
      ctx.beginPath();
      ctx.arc(cx, cy, Math.max(12, r), 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(239, 68, 68, ${0.22 + p * 0.55})`;
      ctx.lineWidth = 2 + (i === 0 ? 3 : 0);
      ctx.stroke();
    }

    // Center warning ring
    ctx.beginPath();
    ctx.arc(cx, cy, 86 + pulse * 10, 0, Math.PI * 2);
    ctx.fillStyle = `rgba(239, 68, 68, ${0.14 + p * 0.24})`;
    ctx.fill();
    ctx.lineWidth = 4;
    ctx.strokeStyle = '#f87171';
    ctx.stroke();

    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillStyle = '#ffffff';
    ctx.font = '800 32px "Inter", system-ui, sans-serif';
    ctx.fillText('RISK LEVEL', cx, cy - 16);
    ctx.fillStyle = '#fca5a5';
    ctx.font = '800 28px "JetBrains Mono", monospace';
    ctx.fillText('CRITICAL', cx, cy + 22);
    ctx.restore();
  }

  // Subtle top warning bar
  ctx.save();
  ctx.fillStyle = 'rgba(239, 68, 68, 0.85)';
  ctx.fillRect(0, 0, W, 5);
  ctx.font = '700 13px "JetBrains Mono", monospace';
  ctx.fillStyle = 'rgba(252, 165, 165, 0.88)';
  ctx.textAlign = 'left';
  ctx.fillText('THREAT TELEMETRY  //  ACTIVE RISK WINDOW', 36, 36);
  ctx.textAlign = 'right';
  ctx.fillText(`T-${Math.max(0, 12 - t).toFixed(1)}s`, W - 36, 36);
  ctx.restore();

  // Subtle scanlines overlay
  ctx.save();
  ctx.fillStyle = 'rgba(0, 0, 0, 0.16)';
  for (let y = 0; y < H; y += 4) ctx.fillRect(0, y, W, 1);
  ctx.restore();

  // Bold captions for Act 1
  if (t >= 0.2 && t < 3.85) {
    const a = t < 0.7 ? (t - 0.2) / 0.5 : t > 3.3 ? (3.85 - t) / 0.55 : 1;
    drawBoldCaption(ctx, 'DIGITAL THREATS NEVER SLEEP', 'PHISHING  ·  SPOOFING  ·  DATA BREACHES', a, 'red');
  } else if (t >= 3.95 && t < 7.9) {
    const a = t < 4.45 ? (t - 3.95) / 0.5 : t > 7.35 ? (7.9 - t) / 0.55 : 1;
    drawBoldCaption(ctx, 'DEEPFAKES ARE GETTING REAL', 'SYNTHETIC FACES  ·  AI IMPERSONATION', a, 'red');
  } else if (t >= 8.0 && t < 11.95) {
    const a = t < 8.4 ? (t - 8.0) / 0.4 : 1;
    drawBoldCaption(ctx, 'ZERO COMPROMISE ON SECURITY', 'YOU NEED VERIFIED PROTECTION', a, 'red');
  }
}

function drawLogoBadge(
  ctx: CanvasRenderingContext2D,
  logoImg: HTMLImageElement | null,
  cx: number,
  cy: number,
  radius: number,
  alpha = 1,
) {
  ctx.save();
  ctx.globalAlpha = clamp01(alpha);

  // Outer rotating cyan halo
  ctx.shadowColor = 'rgba(34, 211, 238, 0.85)';
  ctx.shadowBlur = 32;
  ctx.beginPath();
  ctx.arc(cx, cy, radius + 6, 0, Math.PI * 2);
  ctx.strokeStyle = '#22d3ee';
  ctx.lineWidth = 3.5;
  ctx.stroke();
  ctx.shadowBlur = 0;

  ctx.beginPath();
  ctx.arc(cx, cy, radius, 0, Math.PI * 2);
  ctx.closePath();
  ctx.clip();

  if (logoImg && logoImg.complete && logoImg.naturalWidth > 0) {
    ctx.drawImage(logoImg, cx - radius, cy - radius, radius * 2, radius * 2);
  } else {
    const grad = ctx.createLinearGradient(cx - radius, cy - radius, cx + radius, cy + radius);
    grad.addColorStop(0, '#0284c7');
    grad.addColorStop(1, '#22d3ee');
    ctx.fillStyle = grad;
    ctx.fillRect(cx - radius, cy - radius, radius * 2, radius * 2);
    ctx.fillStyle = '#ffffff';
    ctx.font = `800 ${Math.round(radius * 0.65)}px "Inter", system-ui, sans-serif`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('CG', cx, cy);
  }
  ctx.restore();
}

function drawSolutionAct(
  ctx: CanvasRenderingContext2D,
  t: number,
  logoImg: HTMLImageElement | null,
) {
  const lt = t - TRANSITION_SEC; // 0..18s

  // Bright, futuristic cyan & sapphire corporate tech backdrop
  const bg = ctx.createRadialGradient(W * 0.5, H * 0.38, 40, W * 0.5, H * 0.5, W * 0.78);
  bg.addColorStop(0, '#0c4a6e');
  bg.addColorStop(0.48, '#082f49');
  bg.addColorStop(1, '#041428');
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, W, H);

  // Luminous upper cyan light bloom
  const bloom = ctx.createRadialGradient(W * 0.5, 0, 20, W * 0.5, 100, 620);
  bloom.addColorStop(0, 'rgba(34, 211, 238, 0.35)');
  bloom.addColorStop(1, 'rgba(34, 211, 238, 0)');
  ctx.fillStyle = bloom;
  ctx.fillRect(0, 0, W, H);

  // Sleek futuristic horizon perspective grid
  ctx.save();
  const horizonY = H * 0.68;
  ctx.strokeStyle = 'rgba(56, 189, 248, 0.2)';
  ctx.lineWidth = 1.2;
  for (let i = -14; i <= 14; i++) {
    ctx.beginPath();
    ctx.moveTo(W / 2 + i * 26, horizonY);
    ctx.lineTo(W / 2 + i * 145, H);
    ctx.stroke();
  }
  const scroll = (lt * 0.9) % 1;
  for (let i = 0; i < 8; i++) {
    const p = ((i + scroll) / 8);
    const y = horizonY + Math.pow(p, 2.2) * (H - horizonY);
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(W, y);
    ctx.stroke();
  }
  ctx.restore();

  // Gentle glowing cyan ambient particles
  ctx.save();
  for (let i = 0; i < 36; i++) {
    const px = ((pseudoRand(i * 3 + 11) * W + lt * (12 + (i % 5) * 8)) % W);
    const py = ((pseudoRand(i * 7 + 4) * H - lt * (18 + (i % 4) * 10)) % H + H) % H;
    const rad = 1.5 + pseudoRand(i + 20) * 3;
    ctx.fillStyle = `rgba(103, 232, 249, ${0.18 + 0.35 * pseudoRand(i + 50)})`;
    ctx.beginPath();
    ctx.arc(px, py, rad, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.restore();

  // Top cyan brand strip
  ctx.save();
  ctx.fillStyle = '#22d3ee';
  ctx.fillRect(0, 0, W, 5);
  ctx.font = '700 13px "JetBrains Mono", monospace';
  ctx.fillStyle = '#7dd3fc';
  ctx.textAlign = 'left';
  ctx.fillText('CYBERGUARD AI  //  ACTIVE DEFENSE & VERIFICATION', 36, 36);
  ctx.textAlign = 'right';
  ctx.fillStyle = '#67e8f9';
  ctx.fillText('STATUS: PROTECTED', W - 36, 36);
  ctx.restore();

  // ---------- Beat 4 (12–17s): Shield Reveal & CyberGuard AI Hero ----------
  if (lt < 5.4) {
    const enter = easeOutCubic(lt / 0.85);
    const exit = lt > 4.6 ? 1 - (lt - 4.6) / 0.8 : 1;
    const cx = W / 2;
    const cy = H * 0.42;

    ctx.save();
    ctx.globalAlpha = clamp01(enter * exit);

    // Rotating orbital rings
    for (let i = 0; i < 3; i++) {
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(lt * (i % 2 === 0 ? 0.55 : -0.4) + i);
      ctx.beginPath();
      ctx.arc(0, 0, 145 + i * 28, 0, Math.PI * 1.4);
      ctx.strokeStyle = i === 0 ? 'rgba(34, 211, 238, 0.78)' : 'rgba(56, 189, 248, 0.38)';
      ctx.lineWidth = i === 0 ? 3.5 : 2;
      ctx.stroke();
      ctx.restore();
    }

    // Glowing crystalline digital shield
    const scale = 0.75 + enter * 0.25;
    ctx.save();
    ctx.translate(cx, cy);
    ctx.scale(scale, scale);
    drawShieldPath(ctx, 0, 0, 128);
    const sGrad = ctx.createLinearGradient(-120, -130, 120, 130);
    sGrad.addColorStop(0, 'rgba(34, 211, 238, 0.28)');
    sGrad.addColorStop(1, 'rgba(14, 165, 233, 0.14)');
    ctx.fillStyle = sGrad;
    ctx.fill();
    ctx.shadowColor = 'rgba(34, 211, 238, 0.9)';
    ctx.shadowBlur = 32;
    ctx.lineWidth = 4;
    ctx.strokeStyle = '#67e8f9';
    ctx.stroke();
    ctx.restore();

    // Real uploaded CyberGuard AI logo inside shield
    drawLogoBadge(ctx, logoImg, cx, cy - 4, 58, 1);

    // Horizontal scan beam across shield
    const beamY = cy - 115 + ((lt * 130) % 230);
    const beam = ctx.createLinearGradient(cx - 140, beamY, cx + 140, beamY);
    beam.addColorStop(0, 'rgba(34,211,238,0)');
    beam.addColorStop(0.5, 'rgba(186,230,253,0.95)');
    beam.addColorStop(1, 'rgba(34,211,238,0)');
    ctx.fillStyle = beam;
    ctx.fillRect(cx - 140, beamY, 280, 3);
    ctx.restore();

    const capAlpha = lt < 0.6 ? lt / 0.6 : lt > 4.6 ? (5.4 - lt) / 0.8 : 1;
    drawBoldCaption(ctx, 'CYBERGUARD AI', 'AI SECURITY & DEEPFAKE DETECTION PLATFORM', capAlpha, 'cyan');
  }

  // ---------- Beat 5 (17–22s): Real-Time Image & Video Verification Showcase ----------
  if (lt >= 4.9 && lt < 10.4) {
    const local = lt - 4.9;
    const enter = easeOutCubic(local / 0.65);
    const exit = local > 4.8 ? 1 - (local - 4.8) / 0.7 : 1;
    ctx.save();
    ctx.globalAlpha = clamp01(enter * exit);

    // Two sleek side-by-side glassmorphic verification panels
    const cardW = 510;
    const cardH = 310;
    const yCard = 138 + (1 - enter) * 26;
    const leftX = 110;
    const rightX = W - 110 - cardW;

    const drawScannerCard = (
      x: number,
      title: string,
      badge: string,
      metrics: Array<[string, string]>,
      phase: number,
      isVideo: boolean,
    ) => {
      drawRoundedRect(ctx, x, yCard, cardW, cardH, 18);
      ctx.fillStyle = 'rgba(7, 28, 52, 0.82)';
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.65)';
      ctx.stroke();

      // Header bar
      ctx.font = '700 18px "Inter", system-ui, sans-serif';
      ctx.fillStyle = '#e0f2fe';
      ctx.textAlign = 'left';
      ctx.fillText(title, x + 28, yCard + 38);

      drawRoundedRect(ctx, x + cardW - 148, yCard + 20, 120, 28, 14);
      ctx.fillStyle = 'rgba(16, 185, 129, 0.22)';
      ctx.fill();
      ctx.strokeStyle = '#34d399';
      ctx.lineWidth = 1.2;
      ctx.stroke();
      ctx.font = '700 11px "JetBrains Mono", monospace';
      ctx.fillStyle = '#6ee7b7';
      ctx.textAlign = 'center';
      ctx.fillText(badge, x + cardW - 88, yCard + 38);

      // Scanning preview area
      const px = x + 28;
      const py = yCard + 68;
      const pw = cardW - 56;
      const ph = 138;
      drawRoundedRect(ctx, px, py, pw, ph, 10);
      ctx.fillStyle = 'rgba(3, 15, 32, 0.9)';
      ctx.fill();
      ctx.strokeStyle = 'rgba(34, 211, 238, 0.4)';
      ctx.stroke();

      if (!isVideo) {
        // Image biometric reticle graphic
        const fcx = px + pw * 0.5;
        const fcy = py + ph * 0.5;
        ctx.strokeStyle = 'rgba(34, 211, 238, 0.78)';
        ctx.lineWidth = 1.8;
        ctx.beginPath();
        ctx.ellipse(fcx, fcy, 38, 48, 0, 0, Math.PI * 2);
        ctx.stroke();

        // Reticle brackets
        [
          [-68, -46, 1, 1], [68, -46, -1, 1], [-68, 46, 1, -1], [68, 46, -1, -1],
        ].forEach(([bx, by, dx, dy]) => {
          ctx.beginPath();
          ctx.moveTo(fcx + bx, fcy + by + dy * 16);
          ctx.lineTo(fcx + bx, fcy + by);
          ctx.lineTo(fcx + bx + dx * 16, fcy + by);
          ctx.stroke();
        });
      } else {
        // Multi-frame video timeline strip
        const frameW = (pw - 56) / 5;
        for (let f = 0; f < 5; f++) {
          const fx = px + 16 + f * (frameW + 6);
          const active = Math.floor((phase * 5) % 5) === f;
          drawRoundedRect(ctx, fx, py + 24, frameW, 66, 6);
          ctx.fillStyle = active ? 'rgba(34, 211, 238, 0.25)' : 'rgba(14, 116, 144, 0.14)';
          ctx.fill();
          ctx.strokeStyle = active ? '#67e8f9' : 'rgba(56, 189, 248, 0.35)';
          ctx.lineWidth = active ? 2 : 1;
          ctx.stroke();
        }
        // Optical flow waveform bar
        ctx.beginPath();
        for (let sx = 0; sx < pw - 32; sx += 8) {
          const wy = py + 112 + Math.sin(sx * 0.08 + phase * 10) * 10;
          if (sx === 0) ctx.moveTo(px + 16 + sx, wy);
          else ctx.lineTo(px + 16 + sx, wy);
        }
        ctx.strokeStyle = '#22d3ee';
        ctx.lineWidth = 2;
        ctx.stroke();
      }

      // Sweeping scan line
      const sy = py + ((phase * 115) % ph);
      ctx.fillStyle = 'rgba(103, 232, 249, 0.9)';
      ctx.fillRect(px + 2, sy, pw - 4, 2.5);

      // Metric rows
      metrics.forEach(([k, v], i) => {
        const my = yCard + 236 + i * 28;
        ctx.font = '500 13px "JetBrains Mono", monospace';
        ctx.textAlign = 'left';
        ctx.fillStyle = '#93c5fd';
        ctx.fillText(k, x + 28, my);
        ctx.textAlign = 'right';
        ctx.fillStyle = '#e0f2fe';
        ctx.fillText(v, x + cardW - 28, my);
      });
    };

    drawScannerCard(
      leftX,
      'Image Forensic Scanner',
      'VERIFIED',
      [
        ['INTEGRITY HASH', 'SHA-256 MATCH'],
        ['MAGIC BYTES', 'JPEG/PNG/WEBP OK'],
        ['PIPELINE', 'AI + PYTORCH ADAPTER'],
      ],
      local,
      false,
    );

    drawScannerCard(
      rightX,
      'Video Deepfake Pipeline',
      'SCANNING',
      [
        ['FRAME SAMPLING', 'ACTIVE TELEMETRY'],
        ['LIP-SYNC CHECK', 'REAL-TIME CONTRACT'],
        ['AUDIT EXPORT', 'TIMESTAMPED PDF'],
      ],
      local + 0.6,
      true,
    );
    ctx.restore();

    const capAlpha = local < 0.5 ? local / 0.5 : local > 4.8 ? (5.5 - local) / 0.7 : 1;
    drawBoldCaption(ctx, 'REAL-TIME IMAGE & VIDEO VERIFICATION', 'EXPLAINABLE FORENSICS  ·  ZERO-SSRF URL TRIAGE', capAlpha, 'cyan');
  }

  // ---------- Beat 6 (22–25.3s): Digital Shield Deflecting Threats ----------
  if (lt >= 9.9 && lt < 13.7) {
    const local = lt - 9.9;
    const enter = easeOutCubic(local / 0.55);
    const exit = local > 3.1 ? 1 - (local - 3.1) / 0.6 : 1;
    const cx = W / 2;
    const cy = H * 0.44;
    ctx.save();
    ctx.globalAlpha = clamp01(enter * exit);

    // Shield dome arc
    for (let i = 0; i < 3; i++) {
      ctx.beginPath();
      ctx.arc(cx, cy, 175 + i * 32, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(34, 211, 238, ${0.5 - i * 0.14})`;
      ctx.lineWidth = i === 0 ? 4 : 2;
      ctx.stroke();
    }

    // Incoming red threat streaks deflected into cyan sparkles
    for (let i = 0; i < 10; i++) {
      const ang = (i / 10) * Math.PI * 2 + local * 0.25;
      const dist = 360 - ((local * 190 + i * 65) % 210);
      const sx = cx + Math.cos(ang) * dist;
      const sy = cy + Math.sin(ang) * dist;
      if (dist > 178) {
        ctx.fillStyle = '#fb7185';
        ctx.beginPath();
        ctx.arc(sx, sy, 5, 0, Math.PI * 2);
        ctx.fill();
      } else {
        ctx.fillStyle = '#67e8f9';
        ctx.beginPath();
        ctx.arc(cx + Math.cos(ang) * 176, cy + Math.sin(ang) * 176, 8, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    // Center shield icon
    drawShieldPath(ctx, cx, cy, 86);
    ctx.fillStyle = 'rgba(14, 165, 233, 0.28)';
    ctx.fill();
    ctx.lineWidth = 4;
    ctx.strokeStyle = '#67e8f9';
    ctx.shadowColor = '#22d3ee';
    ctx.shadowBlur = 28;
    ctx.stroke();
    ctx.shadowBlur = 0;

    // Checkmark inside shield
    ctx.beginPath();
    ctx.moveTo(cx - 28, cy + 4);
    ctx.lineTo(cx - 6, cy + 26);
    ctx.lineTo(cx + 32, cy - 22);
    ctx.lineWidth = 8;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.strokeStyle = '#e0f2fe';
    ctx.stroke();

    // Feature chips flanking shield
    const pills = [
      { x: 245, y: 245, label: 'AI PHISHING DEFENSE' },
      { x: 1035, y: 245, label: 'SHA-256 INTEGRITY' },
      { x: 245, y: 400, label: 'ZERO-SSRF SCANNER' },
      { x: 1035, y: 400, label: 'AUDITABLE REPORTS' },
    ];
    ctx.font = '700 14px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    pills.forEach((p) => {
      drawRoundedRect(ctx, p.x - 135, p.y - 22, 270, 44, 22);
      ctx.fillStyle = 'rgba(7, 36, 68, 0.85)';
      ctx.fill();
      ctx.strokeStyle = 'rgba(34, 211, 238, 0.72)';
      ctx.lineWidth = 1.6;
      ctx.stroke();
      ctx.fillStyle = '#e0f2fe';
      ctx.fillText(p.label, p.x, p.y + 1);
    });
    ctx.restore();

    drawBoldCaption(ctx, 'ZERO COMPROMISE ON SECURITY', 'DEFENSIVE BY DESIGN  ·  BUILT FOR TRUST', enter * exit, 'cyan');
  }

  // ---------- Beat 7 (25.3–30.0s): Clean Futuristic Tech End Screen ----------
  if (lt >= 13.2) {
    const local = lt - 13.2;
    const enter = easeOutCubic(local / 0.7);
    const cx = W / 2;

    ctx.save();
    ctx.globalAlpha = clamp01(enter);

    // Extra crisp bright futuristic center gradient
    const endGrad = ctx.createRadialGradient(cx, H * 0.42, 30, cx, H * 0.42, 560);
    endGrad.addColorStop(0, 'rgba(34, 211, 238, 0.25)');
    endGrad.addColorStop(1, 'rgba(4, 20, 40, 0)');
    ctx.fillStyle = endGrad;
    ctx.fillRect(0, 0, W, H);

    // Logo centered
    drawLogoBadge(ctx, logoImg, cx, 212, 66, enter);

    // Headline: CyberGuard AI
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.font = '800 68px "Inter", "Segoe UI", system-ui, sans-serif';
    ctx.shadowColor = 'rgba(34, 211, 238, 0.55)';
    ctx.shadowBlur = 24;
    ctx.fillStyle = '#ffffff';
    ctx.fillText('CyberGuard AI', cx, 342);
    ctx.shadowBlur = 0;

    // Exact requested end tagline
    ctx.font = '600 28px "Inter", "Segoe UI", system-ui, sans-serif';
    ctx.fillStyle = '#67e8f9';
    ctx.fillText('CyberGuard AI — Try It Free Today', cx, 412);

    // Crisp glowing CTA pill graphic
    const pulseScale = 1 + 0.025 * Math.sin(local * 4.5);
    ctx.save();
    ctx.translate(cx, 504);
    ctx.scale(pulseScale, pulseScale);
    drawRoundedRect(ctx, -182, -32, 364, 64, 32);
    const btnGrad = ctx.createLinearGradient(-180, 0, 180, 0);
    btnGrad.addColorStop(0, '#0284c7');
    btnGrad.addColorStop(1, '#22d3ee');
    ctx.fillStyle = btnGrad;
    ctx.shadowColor = 'rgba(34, 211, 238, 0.72)';
    ctx.shadowBlur = 28;
    ctx.fill();
    ctx.shadowBlur = 0;
    ctx.font = '800 22px "Inter", system-ui, sans-serif';
    ctx.fillStyle = '#041428';
    ctx.fillText('TRY IT FREE TODAY  →', 0, 2);
    ctx.restore();

    // Clean small footer subtitle
    ctx.font = '500 15px "JetBrains Mono", monospace';
    ctx.fillStyle = 'rgba(186, 230, 253, 0.78)';
    ctx.fillText('DEEPFAKE DETECTION  ·  URL TRIAGE  ·  PHISHING DEFENSE', cx, 594);
    ctx.restore();
  }
}

export function renderPromoFrame(
  ctx: CanvasRenderingContext2D,
  timeSec: number,
  logoImg: HTMLImageElement | null,
) {
  const t = Math.max(0, Math.min(PROMO_DURATION_SEC, timeSec));

  ctx.clearRect(0, 0, W, H);

  if (t < TRANSITION_SEC - 0.15) {
    drawThreatAct(ctx, t);
  } else if (t < TRANSITION_SEC + 0.55) {
    // Seamless luminous cyan wipe flash transition right at 12.0s!
    const p = easeInOutCubic((t - (TRANSITION_SEC - 0.15)) / 0.7);
    if (p < 0.5) {
      drawThreatAct(ctx, t);
    } else {
      drawSolutionAct(ctx, t, logoImg);
    }
    const flashAlpha = Math.sin(p * Math.PI);
    ctx.save();
    const wipeGrad = ctx.createLinearGradient(0, 0, W, 0);
    wipeGrad.addColorStop(0, `rgba(14, 165, 233, ${flashAlpha * 0.92})`);
    wipeGrad.addColorStop(0.5, `rgba(224, 242, 254, ${flashAlpha})`);
    wipeGrad.addColorStop(1, `rgba(34, 211, 238, ${flashAlpha * 0.92})`);
    ctx.fillStyle = wipeGrad;
    ctx.fillRect(0, 0, W, H);
    ctx.restore();
  } else {
    drawSolutionAct(ctx, t, logoImg);
  }

  // Subtle integrated progress bar at bottom edge of the 16:9 frame
  const prog = t / PROMO_DURATION_SEC;
  ctx.save();
  ctx.fillStyle = 'rgba(255,255,255,0.12)';
  ctx.fillRect(0, H - 5, W, 5);
  const pGrad = ctx.createLinearGradient(0, 0, W, 0);
  pGrad.addColorStop(0, '#ef4444');
  pGrad.addColorStop(0.4, '#f87171');
  pGrad.addColorStop(0.42, '#22d3ee');
  pGrad.addColorStop(1, '#38bdf8');
  ctx.fillStyle = pGrad;
  ctx.fillRect(0, H - 5, W * prog, 5);
  ctx.restore();
}
