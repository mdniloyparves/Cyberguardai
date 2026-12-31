import React, { useEffect, useRef } from 'react';

interface CommercialCanvasBackdropProps {
  currentTimeRef: React.MutableRefObject<number>;
  sceneIndexRef: React.MutableRefObject<number>;
  isPlayingRef: React.MutableRefObject<boolean>;
}

interface Particle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  size: number;
  color: string;
}

const ACCENT_PALETTE = [
  '#FF2A55', // 0 Intro
  '#00F0FF', // 1 AgentShieldAI
  '#10B981', // 2 Code Audit
  '#00F0FF', // 3 CloudGuardAI
  '#10B981', // 4 Vibe-Code
  '#FF2A55', // 5 PhishGuardAI
  '#00F0FF', // 6 PromptGuardAI
  '#00F0FF', // 7 WebGuardAI
  '#00F0FF', // 8 AttackSurfaceAI
  '#10B981', // 9 BotBlockerAI
  '#FF2A55', // 10 DarkWeb Watchdog
  '#00F0FF', // 11 Outro
];

export function CommercialCanvasBackdrop({
  currentTimeRef,
  sceneIndexRef,
}: CommercialCanvasBackdropProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let rafId = 0;
    let width = 0;
    let height = 0;

    const particles: Particle[] = Array.from({ length: 48 }, (_, i) => ({
      x: ((i * 73) % 100) / 100,
      y: ((i * 41) % 100) / 100,
      vx: (((i % 7) - 3) * 0.00018) || 0.00012,
      vy: (((i % 5) - 2) * 0.00016) || -0.00011,
      size: 1.2 + (i % 3) * 0.75,
      color: i % 5 === 0 ? '#10B981' : i % 7 === 0 ? '#FF2A55' : '#00F0FF',
    }));

    const resize = () => {
      const parent = canvas.parentElement;
      if (!parent) return;
      const rect = parent.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = Math.max(320, rect.width);
      height = Math.max(200, rect.height);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();
    window.addEventListener('resize', resize);

    const drawHexagon = (cx: number, cy: number, r: number) => {
      ctx.beginPath();
      for (let i = 0; i < 6; i += 1) {
        const angle = (Math.PI / 3) * i - Math.PI / 2;
        const px = cx + r * Math.cos(angle);
        const py = cy + r * Math.sin(angle);
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
    };

    const render = () => {
      const t = currentTimeRef.current;
      const sIdx = Math.max(0, Math.min(11, sceneIndexRef.current));
      const localT = t - sIdx * 5;
      const accent = ACCENT_PALETTE[sIdx] ?? '#00F0FF';

      // Deep #070B14 cyber base
      ctx.fillStyle = '#070B14';
      ctx.fillRect(0, 0, width, height);

      const cx = width / 2;
      const cy = height / 2;
      const minDim = Math.min(width, height);

      // Ambient radial glow tinted by current scene (shifts red -> cyan in intro)
      const isIntroBlocked = sIdx === 0 && localT >= 1.65;
      const glowColor = isIntroBlocked
        ? 'rgba(0, 240, 255, 0.14)'
        : accent === '#FF2A55'
          ? 'rgba(255, 42, 85, 0.12)'
          : accent === '#10B981'
            ? 'rgba(16, 185, 129, 0.12)'
            : 'rgba(0, 240, 255, 0.11)';

      const bgGrad = ctx.createRadialGradient(cx, cy, 10, cx, cy, minDim * 0.72);
      bgGrad.addColorStop(0, glowColor);
      bgGrad.addColorStop(1, 'rgba(7, 11, 20, 0)');
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, width, height);

      // Scrolling cyber grid lines
      const gridSpacing = Math.max(36, Math.round(minDim * 0.085));
      const offsetY = (t * 22) % gridSpacing;
      ctx.strokeStyle = 'rgba(0, 240, 255, 0.055)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (let x = cx % gridSpacing; x < width; x += gridSpacing) {
        ctx.moveTo(x, 0);
        ctx.lineTo(x, height);
      }
      for (let y = offsetY; y < height; y += gridSpacing) {
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
      }
      ctx.stroke();

      // Rotating radar sweep cone
      const radarRadius = minDim * 0.48;
      const sweepAngle = (t * 1.15) % (Math.PI * 2);

      // Subtle concentric radar rings
      ctx.strokeStyle = 'rgba(0, 240, 255, 0.09)';
      ctx.lineWidth = 1;
      [0.32, 0.62, 0.92].forEach((scale) => {
        ctx.beginPath();
        ctx.arc(cx, cy, radarRadius * scale, 0, Math.PI * 2);
        ctx.stroke();
      });

      // Trailing radar beam wedges
      for (let i = 0; i < 14; i += 1) {
        const a0 = sweepAngle - (i + 1) * 0.045;
        const a1 = sweepAngle - i * 0.045;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, radarRadius, a0, a1);
        ctx.closePath();
        const alpha = (1 - i / 14) * 0.085;
        ctx.fillStyle =
          sIdx === 0 && localT < 1.65
            ? `rgba(255, 42, 85, ${alpha})`
            : `rgba(0, 240, 255, ${alpha})`;
        ctx.fill();
      }

      // Leading crisp radar needle
      ctx.strokeStyle = sIdx === 0 && localT < 1.65 ? 'rgba(255, 42, 85, 0.45)' : 'rgba(0, 240, 255, 0.42)';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(sweepAngle) * radarRadius, cy + Math.sin(sweepAngle) * radarRadius);
      ctx.stroke();

      // Shield-lock hexagonal shockwave on each 5s scene entry
      if (localT >= 0 && localT < 1.4) {
        const p = localT / 1.4;
        const eased = 1 - Math.pow(1 - p, 3);
        ctx.save();
        drawHexagon(cx, cy, minDim * (0.14 + eased * 0.56));
        ctx.strokeStyle =
          sIdx === 11
            ? `rgba(16, 185, 129, ${(1 - p) * 0.55})`
            : `rgba(0, 240, 255, ${(1 - p) * 0.48})`;
        ctx.lineWidth = 2.5 * (1 - p) + 0.5;
        ctx.stroke();
        ctx.restore();
      }

      // Secondary emerald shield-lock ring at t = 2.5s inside product scenes
      if (sIdx >= 1 && sIdx <= 10 && localT >= 2.4 && localT < 3.5) {
        const p = (localT - 2.4) / 1.1;
        ctx.save();
        drawHexagon(cx, cy, minDim * (0.16 + p * 0.34));
        ctx.strokeStyle = `rgba(16, 185, 129, ${(1 - p) * 0.35})`;
        ctx.lineWidth = 1.5;
        ctx.stroke();
        ctx.restore();
      }

      // Floating cyber particles & neural links
      for (let i = 0; i < particles.length; i += 1) {
        const pt = particles[i];
        pt.x = (pt.x + pt.vx + 1) % 1;
        pt.y = (pt.y + pt.vy + 1) % 1;
        const px = pt.x * width;
        const py = pt.y * height;

        ctx.fillStyle = pt.color;
        ctx.globalAlpha = 0.45;
        ctx.beginPath();
        ctx.arc(px, py, pt.size, 0, Math.PI * 2);
        ctx.fill();

        for (let j = i + 1; j < particles.length; j += 1) {
          const other = particles[j];
          const ox = other.x * width;
          const oy = other.y * height;
          const dx = px - ox;
          const dy = py - oy;
          const dist = Math.hypot(dx, dy);
          if (dist < 110) {
            ctx.strokeStyle = 'rgba(0, 240, 255, 0.14)';
            ctx.globalAlpha = (1 - dist / 110) * 0.35;
            ctx.lineWidth = 0.8;
            ctx.beginPath();
            ctx.moveTo(px, py);
            ctx.lineTo(ox, oy);
            ctx.stroke();
          }
        }
      }
      ctx.globalAlpha = 1;

      // Subtle CRT scanline sheen
      ctx.fillStyle = 'rgba(0, 0, 0, 0.08)';
      for (let y = 0; y < height; y += 4) {
        ctx.fillRect(0, y, width, 1);
      }

      rafId = requestAnimationFrame(render);
    };

    rafId = requestAnimationFrame(render);

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
    };
  }, [currentTimeRef, sceneIndexRef]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="absolute inset-0 w-full h-full block pointer-events-none"
    />
  );
}
