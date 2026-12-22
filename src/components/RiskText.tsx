import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert } from 'lucide-react';
import type { RiskLevel, ThreatSeverity } from '../../shared/types';

export function RiskLabel({ level }: { level: RiskLevel | ThreatSeverity }) {
  switch (level) {
    case 'critical':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-red-400 whitespace-nowrap">
          <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
          Critical
        </span>
      );
    case 'high':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-orange-400 whitespace-nowrap">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          High
        </span>
      );
    case 'medium':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          Medium
        </span>
      );
    case 'low':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
          Low
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
          <HelpCircle className="w-3.5 h-3.5 shrink-0" />
          Inconclusive
        </span>
      );
  }
}

export function scanTypeLabel(scanType: string): string {
  switch (scanType) {
    case 'deepfake_image':
      return 'Image Forensics';
    case 'deepfake_video':
      return 'Video Forensics';
    case 'url_scan':
      return 'URL Triage';
    case 'phishing_scan':
      return 'Phishing Triage';
    case 'malware_scan':
      return 'Malware Static Analysis';
    default:
      return scanType.replace(/_/g, ' ');
  }
}

export function engineStatusLabel(status: string): string {
  switch (status) {
    case 'completed':
      return 'Completed';
    case 'preliminary_only':
      return 'Preliminary AI Only';
    case 'detector_unavailable':
      return 'ML Detector Unconnected';
    default:
      return status;
  }
}
