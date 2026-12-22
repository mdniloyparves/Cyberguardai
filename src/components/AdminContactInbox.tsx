import { useMemo, useState } from 'react';
import {
  Archive,
  Check,
  Copy,
  Mail,
  MailOpen,
  Reply,
  Search,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { FIELD_LIMITS, type ContactInquiryStatus } from '../../shared/types';
import { formatTimestamp, type ContactInquiryDoc } from '../services/firestoreService';

const STATUS_META: Record<
  ContactInquiryStatus,
  { label: string; colorClass: string }
> = {
  new: { label: 'New', colorClass: 'text-blue-300' },
  read: { label: 'Read', colorClass: 'text-slate-300' },
  replied: { label: 'Replied', colorClass: 'text-emerald-400' },
  archived: { label: 'Archived', colorClass: 'text-slate-400' },
  spam: { label: 'Spam', colorClass: 'text-red-400' },
};

interface AdminContactInboxProps {
  isAdmin: boolean;
  inquiries: ContactInquiryDoc[];
  onUpdate: (params: {
    inquiry: ContactInquiryDoc;
    status: ContactInquiryStatus;
    adminNotes: string;
  }) => Promise<void>;
  onDelete: (inquiry: ContactInquiryDoc) => Promise<void>;
}

export function AdminContactInbox({
  isAdmin,
  inquiries,
  onUpdate,
  onDelete,
}: AdminContactInboxProps) {
  const [filter, setFilter] = useState<'all' | ContactInquiryStatus>('all');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const counts = useMemo(() => {
    const map: Record<'all' | ContactInquiryStatus, number> = {
      all: inquiries.length,
      new: 0,
      read: 0,
      replied: 0,
      archived: 0,
      spam: 0,
    };
    for (const item of inquiries) {
      const st = item.status || 'new';
      map[st] += 1;
    }
    return map;
  }, [inquiries]);

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return inquiries.filter((item) => {
      const st = item.status || 'new';
      if (filter !== 'all' && st !== filter) return false;
      if (!term) return true;
      return (
        item.name.toLowerCase().includes(term) ||
        item.email.toLowerCase().includes(term) ||
        (item.company || '').toLowerCase().includes(term) ||
        item.message.toLowerCase().includes(term)
      );
    });
  }, [inquiries, filter, search]);

  const selected = useMemo(
    () => filtered.find((i) => i.id === selectedId) || filtered[0] || null,
    [filtered, selectedId],
  );

  if (!isAdmin) {
    return (
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-8 text-center text-xs text-slate-400">
        Sign in with a verified administrator Google account above to access the protected Contact
        Inbox.
      </div>
    );
  }

  const handleStatusChange = async (inquiry: ContactInquiryDoc, nextStatus: ContactInquiryStatus) => {
    setBusyId(inquiry.id);
    try {
      const draft = noteDrafts[inquiry.id] ?? inquiry.adminNotes ?? '';
      await onUpdate({ inquiry, status: nextStatus, adminNotes: draft });
    } finally {
      setBusyId(null);
    }
  };

  const handleSaveNotes = async (inquiry: ContactInquiryDoc) => {
    setBusyId(inquiry.id);
    try {
      const draft = noteDrafts[inquiry.id] ?? inquiry.adminNotes ?? '';
      await onUpdate({
        inquiry,
        status: inquiry.status || 'new',
        adminNotes: draft,
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (inquiry: ContactInquiryDoc) => {
    setBusyId(inquiry.id);
    try {
      await onDelete(inquiry);
      setConfirmDeleteId(null);
      if (selectedId === inquiry.id) setSelectedId(null);
    } finally {
      setBusyId(null);
    }
  };

  const handleCopyEmail = async (inquiry: ContactInquiryDoc) => {
    try {
      await navigator.clipboard.writeText(inquiry.email);
      setCopiedId(inquiry.id);
      setTimeout(() => setCopiedId((prev) => (prev === inquiry.id ? null : prev)), 2000);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  const buildSafeMailto = (inquiry: ContactInquiryDoc) => {
    const email = inquiry.email.trim();
    if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email)) return '#';
    const subject = encodeURIComponent(`Re: Your CyberGuard AI Inquiry`);
    return `mailto:${email}?subject=${subject}`;
  };

  return (
    <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
      <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white">Contact Inbox</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Validated inquiries protected by rate limits, bot defense, and duplicate locks.
            Accessible only to verified administrators.
          </p>
        </div>
        <div className="relative w-full sm:w-64">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search name, email, message..."
            className="w-full pl-8 pr-3 py-1.5 bg-[#050a14] border border-[#243859] rounded-md text-xs text-white focus:outline-none focus:border-blue-500"
          />
        </div>
      </div>

      {/* Filter Bar */}
      <div className="px-6 py-3 border-b border-[#16243d] flex flex-wrap gap-2">
        {(['all', 'new', 'read', 'replied', 'archived', 'spam'] as const).map((key) => (
          <button
            key={key}
            type="button"
            onClick={() => setFilter(key)}
            className={`px-3 py-1 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap capitalize ${
              filter === key
                ? 'bg-blue-600/20 border border-blue-500/70 text-blue-200'
                : 'bg-[#070e1c] border border-[#1e304d] text-slate-400 hover:text-white'
            }`}
          >
            {key} ({counts[key]})
          </button>
        ))}
      </div>

      {filtered.length === 0 ? (
        <div className="p-10 text-center text-xs text-slate-500">
          {inquiries.length === 0
            ? 'No contact inquiries yet.'
            : 'No inquiries match the current filter or search.'}
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 min-h-[380px]">
          {/* Left Message List */}
          <div className="lg:col-span-5 border-b lg:border-b-0 lg:border-r border-[#16243d] divide-y divide-[#132138] max-h-[560px] overflow-y-auto">
            {filtered.map((item) => {
              const st = item.status || 'new';
              const meta = STATUS_META[st];
              const isSelected = selected?.id === item.id;
              const score = item.spamScore ?? 0;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSelectedId(item.id);
                    setConfirmDeleteId(null);
                  }}
                  className={`w-full text-left px-5 py-4 transition-colors cursor-pointer ${
                    isSelected ? 'bg-[#101e36]' : 'hover:bg-[#0d172b]/70'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-white truncate">{item.name}</p>
                      <p className="text-xs font-mono text-slate-400 truncate mt-0.5">
                        {item.email}
                      </p>
                    </div>
                    <span className={`text-[11px] font-medium shrink-0 ${meta.colorClass}`}>
                      {meta.label}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 line-clamp-2 mt-2 leading-relaxed">
                    {item.message}
                  </p>
                  <div className="flex items-center justify-between gap-2 mt-2.5 text-[11px] text-slate-500 font-mono tabular-nums">
                    <span>{formatTimestamp(item.createdAt)}</span>
                    {score > 0 && (
                      <span className={score >= 40 ? 'text-amber-300' : 'text-slate-400'}>
                        Spam {score}/100
                      </span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Right Detail Panel */}
          <div className="lg:col-span-7 p-6 flex flex-col gap-5">
            {selected ? (
              <>
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <h3 className="text-lg font-semibold text-white">{selected.name}</h3>
                    <div className="flex flex-wrap items-center gap-3 text-xs">
                      <a
                        href={buildSafeMailto(selected)}
                        className="font-mono text-blue-400 hover:text-blue-300 underline underline-offset-4 break-all"
                      >
                        {selected.email}
                      </a>
                      <button
                        type="button"
                        onClick={() => void handleCopyEmail(selected)}
                        className="inline-flex items-center gap-1 text-slate-400 hover:text-white cursor-pointer"
                      >
                        {copiedId === selected.id ? (
                          <>
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                            <span className="text-emerald-400">Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" />
                            <span>Copy</span>
                          </>
                        )}
                      </button>
                    </div>
                    {selected.company && (
                      <p className="text-xs text-slate-400">Organization: {selected.company}</p>
                    )}
                  </div>
                  <div className="text-right text-[11px] text-slate-400 font-mono tabular-nums space-y-0.5">
                    <p>{formatTimestamp(selected.createdAt)}</p>
                    <p className={STATUS_META[selected.status || 'new'].colorClass}>
                      Status: {STATUS_META[selected.status || 'new'].label}
                    </p>
                    <p>Spam Score: {selected.spamScore ?? 0}/100</p>
                  </div>
                </div>

                <div className="bg-[#050a14] border border-[#1a2b47] rounded-md p-4 text-sm text-slate-200 whitespace-pre-wrap leading-relaxed break-words">
                  {selected.message}
                </div>

                {/* Action Controls */}
                <div className="flex flex-wrap items-center gap-2">
                  <a
                    href={buildSafeMailto(selected)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md"
                  >
                    <Reply className="w-3.5 h-3.5" />
                    <span>Reply by Email</span>
                  </a>
                  <button
                    type="button"
                    disabled={busyId === selected.id}
                    onClick={() => void handleStatusChange(selected, 'read')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer disabled:opacity-50"
                  >
                    <MailOpen className="w-3.5 h-3.5" />
                    <span>Mark Read</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId === selected.id}
                    onClick={() => void handleStatusChange(selected, 'replied')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-emerald-950/60 hover:bg-emerald-900/60 text-emerald-300 border border-emerald-700/60 rounded-md cursor-pointer disabled:opacity-50"
                  >
                    <Mail className="w-3.5 h-3.5" />
                    <span>Mark Replied</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId === selected.id}
                    onClick={() => void handleStatusChange(selected, 'archived')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-300 border border-[#243859] rounded-md cursor-pointer disabled:opacity-50"
                  >
                    <Archive className="w-3.5 h-3.5" />
                    <span>Archive</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId === selected.id}
                    onClick={() => void handleStatusChange(selected, 'spam')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-amber-950/50 hover:bg-amber-900/60 text-amber-300 border border-amber-700/60 rounded-md cursor-pointer disabled:opacity-50"
                  >
                    <ShieldAlert className="w-3.5 h-3.5" />
                    <span>Mark Spam</span>
                  </button>
                </div>

                {/* Internal Admin Notes */}
                <div className="space-y-2 pt-2 border-t border-[#16243d]">
                  <label
                    htmlFor="admin-inbox-notes"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Internal Admin Notes
                  </label>
                  <textarea
                    id="admin-inbox-notes"
                    rows={3}
                    maxLength={FIELD_LIMITS.CONTACT_ADMIN_NOTES_MAX}
                    value={noteDrafts[selected.id] ?? selected.adminNotes ?? ''}
                    onChange={(e) =>
                      setNoteDrafts((prev) => ({ ...prev, [selected.id]: e.target.value }))
                    }
                    placeholder="Add triage notes, follow-up date, or ticket reference..."
                    className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-xs text-white focus:outline-none focus:border-blue-500 resize-y"
                  />
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <button
                      type="button"
                      disabled={busyId === selected.id}
                      onClick={() => void handleSaveNotes(selected)}
                      className="px-3.5 py-1.5 text-xs font-medium bg-[#122038] hover:bg-[#1a2e50] text-slate-200 border border-[#243859] rounded-md cursor-pointer disabled:opacity-50"
                    >
                      {busyId === selected.id ? 'Saving...' : 'Save Notes'}
                    </button>

                    {confirmDeleteId === selected.id ? (
                      <div className="inline-flex items-center gap-2">
                        <span className="text-[11px] text-red-300">Delete permanently?</span>
                        <button
                          type="button"
                          disabled={busyId === selected.id}
                          onClick={() => void handleDelete(selected)}
                          className="px-3 py-1 text-xs font-semibold bg-red-600 hover:bg-red-500 text-white rounded cursor-pointer disabled:opacity-50"
                        >
                          Confirm
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="px-2.5 py-1 text-xs text-slate-400 hover:text-white cursor-pointer"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(selected.id)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs text-red-300 hover:text-red-200 border border-red-900/60 hover:bg-red-950/40 rounded-md cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>Delete</span>
                      </button>
                    )}
                  </div>
                </div>

                {selected.reviewedBy && (
                  <p className="text-[11px] text-slate-500 font-mono">
                    Last updated by {selected.reviewedBy}
                    {selected.updatedAt ? ` · ${formatTimestamp(selected.updatedAt)}` : ''}
                  </p>
                )}
              </>
            ) : (
              <div className="text-xs text-slate-500">Select an inquiry to inspect details.</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
