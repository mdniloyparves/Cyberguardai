import crypto from 'crypto';
import { FIELD_LIMITS } from '../shared/types.ts';

export interface FileHashBundle {
  sha256: string;
  sha1: string;
  md5: string;
}

export interface DetectedFileFormat {
  detectedType: string;
  category: 'image' | 'video' | 'executable' | 'document' | 'archive' | 'script' | 'text' | 'unknown';
  extensionMismatch: boolean;
  mismatchDetail: string | null;
}

export interface ImageHeaderInspection {
  format: 'png' | 'jpeg' | 'webp' | 'unknown';
  width: number | null;
  height: number | null;
  pixelCount: number | null;
  decompressionGuardPassed: boolean;
  guardFailureReason: string | null;
  hasExifMarker: boolean;
  hasXmpOrC2paMarker: boolean;
  aiSoftwareHints: string[];
}

export interface VideoHeaderInspection {
  container: 'mp4' | 'mov' | 'webm' | 'unknown';
  durationSeconds: number | null;
  hasMetadataAtom: boolean;
  encoderHints: string[];
}

const AI_SOFTWARE_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  { label: 'C2PA / Content Credentials', pattern: /c2pa|jumb|contentcredentials/i },
  { label: 'Adobe Firefly / Photoshop', pattern: /adobe\s*(firefly|photoshop)|photoshop\s*generative/i },
  { label: 'Midjourney', pattern: /midjourney/i },
  { label: 'Stable Diffusion / Automatic1111 / ComfyUI', pattern: /stable\s*diffusion|automatic1111|comfyui|invokeai/i },
  { label: 'OpenAI DALL-E / Sora', pattern: /dall[\s-]?e|openai\s*sora/i },
  { label: 'Runway / Kling / Pika', pattern: /runwayml|kling\s*ai|pika\s*labs/i },
  { label: 'FFmpeg / Lavf encoder', pattern: /lavf\d+|ffmpeg/i },
];

const SUSPICIOUS_STRING_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'PowerShell execution indicator', regex: /powershell(?:\.exe)?\s+(?:-\w+\s+)*(?:-enc|-encodedcommand|downloadstring|iex|bypass)/i },
  { label: 'Hidden window / bypass flag', regex: /(?:-w\s+hidden|-windowstyle\s+hidden|-executionpolicy\s+bypass)/i },
  { label: 'Dynamic code evaluation', regex: /\b(eval\s*\(|exec\s*\(|CreateRemoteThread|VirtualAllocEx|WriteProcessMemory)\b/i },
  { label: 'Persistence / autorun reference', regex: /(CurrentVersion\\Run|schtasks\s+\/create|crontab\s+-|LaunchAgents)/i },
  { label: 'Command interpreter spawn', regex: /(cmd\.exe\s+\/c|\/bin\/sh\s+-c|WScript\.Shell|ShellExecute)/i },
  { label: 'Credential store reference', regex: /(Login Data|Cookies\.sqlite|lsass\.exe|mimikatz|keychain)/i },
  { label: 'External downloader command', regex: /(certutil\s+-urlcache|bitsadmin\s+\/transfer|curl\s+.*\|\s*(?:sh|bash)|wget\s+-qO-)/i },
  { label: 'Base64 long payload hint', regex: /(?:[A-Za-z0-9+/]{80,}={0,2})/ },
];

export function sanitizeUploadedFileName(rawName: string): string {
  const base = (rawName || 'unnamed_file')
    .replace(/\\/g, '/')
    .split('/')
    .pop() || 'unnamed_file';
  const cleaned = base
    .replace(/[^\w.\- ()]/g, '_')
    .replace(/\.{2,}/g, '.')
    .trim();
  return (cleaned || 'unnamed_file').slice(0, FIELD_LIMITS.FILE_NAME_MAX);
}

export function computeFileHashes(buffer: Buffer): FileHashBundle {
  return {
    sha256: crypto.createHash('sha256').update(buffer).digest('hex'),
    sha1: crypto.createHash('sha1').update(buffer).digest('hex'),
    md5: crypto.createHash('md5').update(buffer).digest('hex'),
  };
}

export function computeShannonEntropy(buffer: Buffer): number {
  if (buffer.length === 0) return 0;
  const counts = new Uint32Array(256);
  const sampleLen = Math.min(buffer.length, 512 * 1024);
  for (let i = 0; i < sampleLen; i++) {
    counts[buffer[i]]++;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / sampleLen;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function getFileExtension(fileName: string): string {
  const idx = fileName.lastIndexOf('.');
  if (idx === -1 || idx === fileName.length - 1) return '';
  return fileName.slice(idx + 1).toLowerCase();
}

export function detectFileFormat(buffer: Buffer, fileName: string): DetectedFileFormat {
  const ext = getFileExtension(fileName);
  let detectedType = 'unknown/binary';
  let category: DetectedFileFormat['category'] = 'unknown';

  if (buffer.length >= 8 && buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) {
    detectedType = 'image/png';
    category = 'image';
  } else if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    detectedType = 'image/jpeg';
    category = 'image';
  } else if (
    buffer.length >= 12 &&
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    detectedType = 'image/webp';
    category = 'image';
  } else if (buffer.length >= 6 && (buffer.subarray(0, 6).toString('ascii') === 'GIF87a' || buffer.subarray(0, 6).toString('ascii') === 'GIF89a')) {
    detectedType = 'image/gif';
    category = 'image';
  } else if (buffer.length >= 12 && buffer.subarray(4, 8).toString('ascii') === 'ftyp') {
    const brand = buffer.subarray(8, 12).toString('ascii').toLowerCase();
    detectedType = brand.includes('qt') ? 'video/quicktime' : 'video/mp4';
    category = 'video';
  } else if (buffer.length >= 4 && buffer[0] === 0x1a && buffer[1] === 0x45 && buffer[2] === 0xdf && buffer[3] === 0xa3) {
    detectedType = 'video/webm';
    category = 'video';
  } else if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) {
    detectedType = 'application/x-dosexec (PE/MZ)';
    category = 'executable';
  } else if (buffer.length >= 4 && buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) {
    detectedType = 'application/x-elf (Linux ELF)';
    category = 'executable';
  } else if (
    buffer.length >= 4 &&
    ((buffer[0] === 0xfe && buffer[1] === 0xed && buffer[2] === 0xfa && (buffer[3] === 0xce || buffer[3] === 0xcf)) ||
      (buffer[0] === 0xcf && buffer[1] === 0xfa && buffer[2] === 0xed && buffer[3] === 0xfe))
  ) {
    detectedType = 'application/x-mach-binary (Mach-O)';
    category = 'executable';
  } else if (buffer.length >= 5 && buffer.subarray(0, 5).toString('ascii') === '%PDF-') {
    detectedType = 'application/pdf';
    category = 'document';
  } else if (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03 && buffer[3] === 0x04) {
    const officeExts = new Set(['docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'jar', 'apk']);
    detectedType = officeExts.has(ext) ? `application/zip-container (.${ext})` : 'application/zip';
    category = 'archive';
  } else {
    const headText = buffer.subarray(0, Math.min(buffer.length, 512)).toString('utf8');
    if (
      headText.startsWith('#!') ||
      /<\s*script\b/i.test(headText) ||
      /\b(powershell|wscript|cscript|function\s+\w+\s*\(|import\s+os)\b/i.test(headText)
    ) {
      detectedType = 'text/script';
      category = 'script';
    } else if (/^[\t\r\n\x20-\x7e]*$/.test(headText.slice(0, 128)) && headText.length > 0) {
      detectedType = 'text/plain';
      category = 'text';
    }
  }

  let extensionMismatch = false;
  let mismatchDetail: string | null = null;
  const benignExts = new Set(['jpg', 'jpeg', 'png', 'webp', 'gif', 'pdf', 'txt', 'csv', 'mp4', 'mov', 'webm', 'doc', 'docx', 'xls', 'xlsx']);
  const execExts = new Set(['exe', 'dll', 'scr', 'sys', 'elf', 'bin', 'so', 'dylib']);
  const scriptExts = new Set(['ps1', 'vbs', 'js', 'sh', 'bat', 'cmd', 'py', 'rb']);

  if (category === 'executable' && benignExts.has(ext)) {
    extensionMismatch = true;
    mismatchDetail = `File claims extension ".${ext}" but magic bytes match ${detectedType}.`;
  } else if (category === 'script' && benignExts.has(ext) && ext !== 'txt') {
    extensionMismatch = true;
    mismatchDetail = `File claims extension ".${ext}" but content begins with script syntax.`;
  } else if (category === 'image' && execExts.has(ext)) {
    extensionMismatch = true;
    mismatchDetail = `File claims executable extension ".${ext}" but header is ${detectedType}.`;
  } else if (category === 'archive' && ext === 'exe') {
    extensionMismatch = true;
    mismatchDetail = 'File uses ".exe" extension but starts with a ZIP archive header.';
  } else if (category === 'document' && scriptExts.has(ext)) {
    extensionMismatch = true;
    mismatchDetail = `File uses script extension ".${ext}" but magic bytes indicate PDF.`;
  }

  return {
    detectedType,
    category,
    extensionMismatch,
    mismatchDetail,
  };
}

function scanMarkerHints(buffer: Buffer): {
  hasExifMarker: boolean;
  hasXmpOrC2paMarker: boolean;
  aiSoftwareHints: string[];
} {
  const head = buffer.subarray(0, Math.min(buffer.length, 256 * 1024));
  const tail = buffer.length > 256 * 1024 ? buffer.subarray(buffer.length - 64 * 1024) : Buffer.alloc(0);
  const sample = Buffer.concat([head, tail]).toString('latin1');

  const hasExifMarker = /Exif\x00\x00|eXIf/i.test(sample);
  const hasXmpOrC2paMarker = /http:\/\/ns\.adobe\.com\/xap|c2pa|jumb|contentcredentials/i.test(sample);
  const hints: string[] = [];
  for (const item of AI_SOFTWARE_PATTERNS) {
    if (item.pattern.test(sample)) {
      hints.push(item.label);
    }
  }
  return { hasExifMarker, hasXmpOrC2paMarker, aiSoftwareHints: hints };
}

export function inspectImageHeader(buffer: Buffer): ImageHeaderInspection {
  let format: ImageHeaderInspection['format'] = 'unknown';
  let width: number | null = null;
  let height: number | null = null;

  // PNG IHDR parser
  if (buffer.length >= 24 && buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) {
    format = 'png';
    if (buffer.subarray(12, 16).toString('ascii') === 'IHDR') {
      width = buffer.readUInt32BE(16);
      height = buffer.readUInt32BE(20);
    }
  } else if (buffer.length >= 4 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    // JPEG SOF0/SOF1/SOF2 parser
    format = 'jpeg';
    let offset = 2;
    while (offset + 8 < buffer.length) {
      if (buffer[offset] !== 0xff) break;
      const marker = buffer[offset + 1];
      offset += 2;
      if (marker === 0xd8 || marker === 0xd9) continue;
      if (offset + 2 > buffer.length) break;
      const segmentLen = buffer.readUInt16BE(offset);
      if (segmentLen < 2 || offset + segmentLen > buffer.length) break;
      if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
        if (offset + 7 <= buffer.length) {
          height = buffer.readUInt16BE(offset + 3);
          width = buffer.readUInt16BE(offset + 5);
        }
        break;
      }
      offset += segmentLen;
    }
  } else if (
    buffer.length >= 30 &&
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    format = 'webp';
    const chunkType = buffer.subarray(12, 16).toString('ascii');
    if (chunkType === 'VP8X' && buffer.length >= 30) {
      width = 1 + buffer.readUIntLE(24, 3);
      height = 1 + buffer.readUIntLE(27, 3);
    } else if (chunkType === 'VP8 ' && buffer.length >= 30) {
      width = buffer.readUInt16LE(26) & 0x3fff;
      height = buffer.readUInt16LE(28) & 0x3fff;
    } else if (chunkType === 'VP8L' && buffer.length >= 25) {
      const bits = buffer.readUInt32LE(21);
      width = (bits & 0x3fff) + 1;
      height = ((bits >> 14) & 0x3fff) + 1;
    }
  }

  const pixelCount = width !== null && height !== null ? width * height : null;
  let decompressionGuardPassed = true;
  let guardFailureReason: string | null = null;

  if (width !== null && height !== null) {
    if (width <= 0 || height <= 0) {
      decompressionGuardPassed = false;
      guardFailureReason = 'Image header declares invalid zero or negative dimensions.';
    } else if (width > FIELD_LIMITS.MAX_IMAGE_DIMENSION || height > FIELD_LIMITS.MAX_IMAGE_DIMENSION) {
      decompressionGuardPassed = false;
      guardFailureReason = `Image dimensions (${width}x${height}) exceed maximum allowed ${FIELD_LIMITS.MAX_IMAGE_DIMENSION}px per side.`;
    } else if (pixelCount !== null && pixelCount > FIELD_LIMITS.MAX_IMAGE_PIXELS) {
      decompressionGuardPassed = false;
      guardFailureReason = `Image pixel count (${pixelCount.toLocaleString()}) exceeds decompression guard limit (${FIELD_LIMITS.MAX_IMAGE_PIXELS.toLocaleString()} pixels).`;
    }
  }

  const markers = scanMarkerHints(buffer);
  return {
    format,
    width,
    height,
    pixelCount,
    decompressionGuardPassed,
    guardFailureReason,
    ...markers,
  };
}

export function inspectVideoHeader(buffer: Buffer): VideoHeaderInspection {
  let container: VideoHeaderInspection['container'] = 'unknown';
  let durationSeconds: number | null = null;
  let hasMetadataAtom = false;

  if (buffer.length >= 12 && buffer.subarray(4, 8).toString('ascii') === 'ftyp') {
    const brand = buffer.subarray(8, 12).toString('ascii').toLowerCase();
    container = brand.includes('qt') ? 'mov' : 'mp4';

    // Safe bounded scan for mvhd atom inside moov header region
    const scanLimit = Math.min(buffer.length, 4 * 1024 * 1024);
    const mvhdIndex = buffer.subarray(0, scanLimit).indexOf('mvhd');
    if (mvhdIndex !== -1 && mvhdIndex + 24 < buffer.length) {
      const version = buffer[mvhdIndex + 4];
      if (version === 0 && mvhdIndex + 24 <= buffer.length) {
        const timescale = buffer.readUInt32BE(mvhdIndex + 16);
        const duration = buffer.readUInt32BE(mvhdIndex + 20);
        if (timescale > 0 && duration > 0) {
          durationSeconds = Number((duration / timescale).toFixed(2));
        }
      } else if (version === 1 && mvhdIndex + 36 <= buffer.length) {
        const timescale = buffer.readUInt32BE(mvhdIndex + 24);
        const durationBig = buffer.readBigUInt64BE(mvhdIndex + 28);
        if (timescale > 0 && durationBig > 0n) {
          durationSeconds = Number((Number(durationBig) / timescale).toFixed(2));
        }
      }
    }
    hasMetadataAtom = buffer.subarray(0, scanLimit).indexOf('meta') !== -1;
  } else if (buffer.length >= 4 && buffer[0] === 0x1a && buffer[1] === 0x45 && buffer[2] === 0xdf && buffer[3] === 0xa3) {
    container = 'webm';
    hasMetadataAtom = true;
  }

  const markers = scanMarkerHints(buffer);
  return {
    container,
    durationSeconds,
    hasMetadataAtom,
    encoderHints: markers.aiSoftwareHints,
  };
}

export function extractStaticArtifacts(buffer: Buffer): {
  suspiciousStrings: string[];
  extractedUrls: string[];
  extractedIps: string[];
} {
  const sampleLen = Math.min(buffer.length, 512 * 1024);
  const text = buffer.subarray(0, sampleLen).toString('latin1');
  const asciiRuns = text.match(/[\x20-\x7e]{6,}/g) || [];

  const suspiciousSet = new Set<string>();
  const urlSet = new Set<string>();
  const ipSet = new Set<string>();

  for (const run of asciiRuns.slice(0, 4000)) {
    const trimmed = run.trim();
    if (!trimmed) continue;

    for (const rule of SUSPICIOUS_STRING_PATTERNS) {
      if (rule.regex.test(trimmed)) {
        suspiciousSet.add(`${rule.label}: ${trimmed.slice(0, 100)}`);
        break;
      }
    }

    const urlMatches = trimmed.match(/https?:\/\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=-]{4,180}/g);
    if (urlMatches) {
      for (const u of urlMatches) {
        if (urlSet.size < 20) urlSet.add(u);
      }
    }

    const ipMatches = trimmed.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g);
    if (ipMatches) {
      for (const ip of ipMatches) {
        if (!ip.startsWith('0.') && !ip.startsWith('255.') && ipSet.size < 20) {
          ipSet.add(ip);
        }
      }
    }

    if (suspiciousSet.size >= 20 && urlSet.size >= 20 && ipSet.size >= 20) {
      break;
    }
  }

  return {
    suspiciousStrings: Array.from(suspiciousSet).slice(0, 20),
    extractedUrls: Array.from(urlSet).slice(0, 15),
    extractedIps: Array.from(ipSet).slice(0, 15),
  };
}
