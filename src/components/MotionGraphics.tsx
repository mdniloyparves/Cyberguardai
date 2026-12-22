import React from 'react';
import { AnimatePresence, motion, useScroll, useSpring } from 'framer-motion';

const EASE_OUT_EXPO: [number, number, number, number] = [0.16, 1, 0.3, 1];

/** Thin electric-blue top progress hairline synced to document scroll via scaleX transform. */
export function ScrollProgressBar() {
  const { scrollYProgress } = useScroll();
  const scaleX = useSpring(scrollYProgress, {
    stiffness: 180,
    damping: 28,
    restDelta: 0.001,
  });

  return (
    <motion.div
      aria-hidden="true"
      style={{ scaleX }}
      className="fixed top-16 left-0 right-0 h-[2px] origin-left bg-gradient-to-r from-blue-600 via-sky-400 to-blue-500 z-50 pointer-events-none"
    />
  );
}

/** Subtle drifting tactical blueprint grid behind hero content, masked softly to transparent. */
export function AmbientGridBackdrop() {
  return (
    <div
      aria-hidden="true"
      className="absolute inset-0 overflow-hidden pointer-events-none [mask-image:radial-gradient(ellipse_75%_65%_at_55%_40%,#000_25%,transparent_85%)]"
    >
      <div className="cg-grid-pattern absolute -inset-12 opacity-80" />
      <div className="absolute -top-24 right-0 w-[420px] h-[420px] rounded-full bg-blue-600/10 blur-3xl" />
      <div className="absolute bottom-0 -left-24 w-[360px] h-[360px] rounded-full bg-sky-500/8 blur-3xl" />
    </div>
  );
}

/** Restrained vector forensic reticle and sweeping scan beam layered inside the hero visual frame. */
export function HeroForensicOverlay() {
  return (
    <div aria-hidden="true" className="absolute inset-0 pointer-events-none overflow-hidden">
      {/* Sweeping horizontal scan beam */}
      <div className="cg-scan-beam absolute left-0 right-0 top-0 h-20 bg-gradient-to-b from-transparent via-blue-400/20 to-blue-400/45 border-b border-blue-400/50" />

      {/* Precision SVG corner brackets */}
      <svg
        viewBox="0 0 100 100"
        preserveAspectRatio="none"
        className="cg-bracket-pulse absolute inset-4 w-[calc(100%-2rem)] h-[calc(100%-2rem)]"
      >
        <path d="M 0 10 L 0 0 L 10 0" fill="none" stroke="rgba(96,165,250,0.65)" strokeWidth="0.6" vectorEffect="non-scaling-stroke" />
        <path d="M 90 0 L 100 0 L 100 10" fill="none" stroke="rgba(96,165,250,0.65)" strokeWidth="0.6" vectorEffect="non-scaling-stroke" />
        <path d="M 0 90 L 0 100 L 10 100" fill="none" stroke="rgba(96,165,250,0.65)" strokeWidth="0.6" vectorEffect="non-scaling-stroke" />
        <path d="M 90 100 L 100 100 L 100 90" fill="none" stroke="rgba(96,165,250,0.65)" strokeWidth="0.6" vectorEffect="non-scaling-stroke" />
      </svg>

      {/* Concentric geometric verification rings */}
      <div className="absolute inset-0 flex items-center justify-center opacity-70">
        <svg viewBox="0 0 240 240" className="w-44 h-44 lg:w-56 lg:h-56">
          <g className="cg-reticle-slow">
            <circle
              cx="120"
              cy="120"
              r="96"
              fill="none"
              stroke="rgba(96,165,250,0.28)"
              strokeWidth="1"
              strokeDasharray="18 14 4 14"
            />
          </g>
          <g className="cg-reticle-reverse">
            <circle
              cx="120"
              cy="120"
              r="72"
              fill="none"
              stroke="rgba(56,189,248,0.38)"
              strokeWidth="1"
              strokeDasharray="44 26 12 26"
            />
          </g>
          <circle
            cx="120"
            cy="120"
            r="46"
            fill="none"
            stroke="rgba(147,197,253,0.18)"
            strokeWidth="0.75"
          />
          <line x1="112" y1="120" x2="128" y2="120" stroke="rgba(96,165,250,0.55)" strokeWidth="1" />
          <line x1="120" y1="112" x2="120" y2="128" stroke="rgba(96,165,250,0.55)" strokeWidth="1" />
        </svg>
      </div>
    </div>
  );
}

/** Active scanning beam overlay shown only while a real upload/forensic analysis is running. */
export function ForensicScanSweep({ active }: { active: boolean }) {
  return (
    <AnimatePresence>
      {active && (
        <motion.div
          aria-hidden="true"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.2 }}
          className="absolute inset-0 pointer-events-none overflow-hidden rounded-md bg-blue-950/20"
        >
          <div className="cg-scan-beam-fast absolute left-0 right-0 top-0 h-16 bg-gradient-to-b from-transparent via-sky-400/25 to-blue-400/55 border-b border-sky-300/75" />
          <div className="absolute inset-2 border border-sky-400/35 rounded-sm" />
        </motion.div>
      )}
    </AnimatePresence>
  );
}

/** Crisp scroll-triggered reveal animation using transform & opacity only. */
export function RevealBlock({
  children,
  delay = 0,
  className = '',
}: {
  children: React.ReactNode;
  delay?: number;
  className?: string;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 18 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.12 }}
      transition={{ duration: 0.45, delay, ease: EASE_OUT_EXPO }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

/** Route/section transition wrapper giving smooth crossfade + gentle settle on navigation. */
export function PageTransition({
  transitionKey,
  children,
}: {
  transitionKey: string;
  children: React.ReactNode;
}) {
  return (
    <AnimatePresence mode="wait" initial={false}>
      <motion.div
        key={transitionKey}
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        exit={{ opacity: 0, y: -6 }}
        transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
      >
        {children}
      </motion.div>
    </AnimatePresence>
  );
}

/** Subtle hover elevation wrapper for interactive feature and bento cards. */
export function MotionCard({
  children,
  delay = 0,
  className = '',
}: {
  children: React.ReactNode;
  delay?: number;
  className?: string;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 16 }}
      whileInView={{ opacity: 1, y: 0 }}
      whileHover={{ y: -2 }}
      viewport={{ once: true, amount: 0.12 }}
      transition={{
        opacity: { duration: 0.42, delay, ease: EASE_OUT_EXPO },
        y: { duration: 0.22, ease: EASE_OUT_EXPO },
      }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

/** Subtle Framer Motion entry + pulsing scanner reticle ring framing a brand logo mark. */
export function LogoReticle({
  children,
  className = '',
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <motion.span
      initial={{ opacity: 0, scale: 0.88 }}
      animate={{ opacity: 1, scale: 1 }}
      whileHover={{ scale: 1.05 }}
      transition={{ duration: 0.42, ease: EASE_OUT_EXPO }}
      className={`relative inline-flex items-center justify-center shrink-0 ${className}`}
    >
      <motion.svg
        aria-hidden="true"
        viewBox="0 0 40 40"
        initial={{ opacity: 0.35, scale: 1 }}
        animate={{ opacity: [0.35, 0.9, 0.35], scale: [1, 1.08, 1] }}
        transition={{ duration: 3.4, repeat: Infinity, ease: 'easeInOut' }}
        className="pointer-events-none absolute -inset-1.5 w-[calc(100%+12px)] h-[calc(100%+12px)]"
      >
        <path d="M 2 10 L 2 2 L 10 2" fill="none" stroke="rgba(96,165,250,0.85)" strokeWidth="1.5" strokeLinecap="round" />
        <path d="M 30 2 L 38 2 L 38 10" fill="none" stroke="rgba(96,165,250,0.85)" strokeWidth="1.5" strokeLinecap="round" />
        <path d="M 2 30 L 2 38 L 10 38" fill="none" stroke="rgba(96,165,250,0.85)" strokeWidth="1.5" strokeLinecap="round" />
        <path d="M 30 38 L 38 38 L 38 30" fill="none" stroke="rgba(96,165,250,0.85)" strokeWidth="1.5" strokeLinecap="round" />
      </motion.svg>
      <span className="relative z-10 inline-flex items-center justify-center">{children}</span>
    </motion.span>
  );
}

/** Pulsing 4-corner SVG scanner reticle overlay for interactive scanner cards. */
export function ScannerReticle({ active = false }: { active?: boolean }) {
  return (
    <motion.svg
      aria-hidden="true"
      viewBox="0 0 100 100"
      preserveAspectRatio="none"
      initial={{ opacity: 0.32 }}
      animate={
        active
          ? { opacity: [0.55, 1, 0.55], scale: [1, 1.006, 1] }
          : { opacity: [0.22, 0.52, 0.22], scale: [1, 1, 1] }
      }
      transition={{
        duration: active ? 1.35 : 3.8,
        repeat: Infinity,
        ease: 'easeInOut',
      }}
      className="pointer-events-none absolute inset-0 w-full h-full z-10"
    >
      <path
        d="M 1 12 L 1 1 L 12 1"
        fill="none"
        stroke={active ? 'rgba(56,189,248,0.95)' : 'rgba(96,165,250,0.55)'}
        strokeWidth="1.5"
        vectorEffect="non-scaling-stroke"
      />
      <path
        d="M 88 1 L 99 1 L 99 12"
        fill="none"
        stroke={active ? 'rgba(56,189,248,0.95)' : 'rgba(96,165,250,0.55)'}
        strokeWidth="1.5"
        vectorEffect="non-scaling-stroke"
      />
      <path
        d="M 1 88 L 1 99 L 12 99"
        fill="none"
        stroke={active ? 'rgba(56,189,248,0.95)' : 'rgba(96,165,250,0.55)'}
        strokeWidth="1.5"
        vectorEffect="non-scaling-stroke"
      />
      <path
        d="M 88 99 L 99 99 L 99 88"
        fill="none"
        stroke={active ? 'rgba(56,189,248,0.95)' : 'rgba(96,165,250,0.55)'}
        strokeWidth="1.5"
        vectorEffect="non-scaling-stroke"
      />
    </motion.svg>
  );
}

/** Subtle Framer Motion mount entry wrapper for scanner card containers. */
export function ScannerCardEntry({
  children,
  delay = 0,
  active = false,
  className = '',
}: {
  children: React.ReactNode;
  delay?: number;
  active?: boolean;
  className?: string;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.36, delay, ease: EASE_OUT_EXPO }}
      className={`relative overflow-hidden ${className}`}
    >
      <ScannerReticle active={active} />
      {children}
    </motion.div>
  );
}

