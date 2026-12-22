import React, { useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Bot, ChevronDown, Search, ShieldCheck } from 'lucide-react';
import { RevealBlock } from './MotionGraphics';

type FaqCategory = 'All' | 'General' | 'Detection Features' | 'Billing & Activation';

interface FaqItem {
  id: string;
  category: Exclude<FaqCategory, 'All'>;
  question: string;
  answer: string;
}

const FAQ_CATEGORIES: FaqCategory[] = [
  'All',
  'General',
  'Detection Features',
  'Billing & Activation',
];

const FAQ_ITEMS: FaqItem[] = [
  {
    id: 'what-is-cyberguard',
    category: 'Detection Features',
    question: 'What is CyberGuard AI and what can it detect?',
    answer:
      'CyberGuard AI is an advanced AI security platform that detects deepfake images and videos, verifies media authenticity, and analyzes suspicious emails, SMS, and URLs using our Phishing Text Detector.',
  },
  {
    id: 'free-trial',
    category: 'Billing & Activation',
    question: 'Is there a free trial available?',
    answer:
      'Yes, every new user gets a one-time free trial to test our deepfake and phishing detection tools before upgrading to a paid plan.',
  },
  {
    id: 'pro-plan-upgrade',
    category: 'Billing & Activation',
    question: 'How do I upgrade to the Pro Plan?',
    answer:
      'Select the Pro Plan ($47), send the payment via Airtm to mdniloyparves76@gmail.com, and submit your Airtm Transaction ID in the confirmation form. Your account will be activated shortly after verification.',
  },
  {
    id: 'privacy-security',
    category: 'General',
    question: 'Are my uploaded images, videos, and messages kept private?',
    answer:
      'Yes, all media and text inputs are processed securely for real-time threat analysis and are never sold or shared with third parties.',
  },
  {
    id: 'multilingual-support',
    category: 'General',
    question: 'Can I get support in my own language?',
    answer:
      'Yes! Click the floating CyberGuard AI Assistant at the bottom-right corner to chat or speak with our live multi-language translator in English, Bengali, Arabic, Spanish, Hindi, and more.',
  },
];

export function FaqSection() {
  const [activeCategory, setActiveCategory] = useState<FaqCategory>('All');
  const [searchQuery, setSearchQuery] = useState('');
  const [openId, setOpenId] = useState<string | null>(FAQ_ITEMS[0].id);

  const filteredFaqs = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return FAQ_ITEMS.filter((item) => {
      const matchesCategory = activeCategory === 'All' || item.category === activeCategory;
      if (!matchesCategory) return false;
      if (!query) return true;
      return (
        item.question.toLowerCase().includes(query) ||
        item.answer.toLowerCase().includes(query) ||
        item.category.toLowerCase().includes(query)
      );
    });
  }, [activeCategory, searchQuery]);

  const handleOpenAssistant = () => {
    window.dispatchEvent(new CustomEvent('cyberguard:open-assistant'));
  };

  return (
    <section
      id="faq"
      aria-labelledby="faq-heading"
      className="max-w-5xl mx-auto px-6 py-20 border-t border-[#16243d]"
    >
      <RevealBlock className="text-center max-w-2xl mx-auto mb-10 space-y-3">
        <p className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-400">
          <ShieldCheck className="w-3.5 h-3.5" />
          <span>Frequently Asked Questions</span>
        </p>
        <h2
          id="faq-heading"
          className="text-3xl md:text-4xl font-semibold tracking-tight text-white"
        >
          Answers about security, detection &amp; billing
        </h2>
        <p className="text-sm text-slate-400 leading-relaxed">
          Search or browse by category to learn how CyberGuard AI protects your media, privacy, and
          workspace activation.
        </p>
      </RevealBlock>

      {/* Search & Category Filter Controls */}
      <RevealBlock delay={0.05} className="space-y-4 mb-8">
        <div className="relative max-w-xl mx-auto">
          <Search
            aria-hidden="true"
            className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
          />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search questions (e.g., deepfake, Airtm, free trial, privacy)..."
            aria-label="Search frequently asked questions"
            className="w-full pl-10 pr-4 py-2.5 bg-[#0a1222] border border-[#1e3354] focus:border-cyan-400/70 rounded-lg text-sm text-white placeholder-slate-500 focus:outline-none transition-colors"
          />
        </div>

        <div
          role="tablist"
          aria-label="FAQ categories"
          className="flex flex-wrap items-center justify-center gap-2"
        >
          {FAQ_CATEGORIES.map((category) => {
            const active = activeCategory === category;
            return (
              <button
                key={category}
                role="tab"
                type="button"
                aria-selected={active}
                onClick={() => setActiveCategory(category)}
                className={`px-3.5 py-1.5 text-xs font-medium rounded-md border transition-colors cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 border-cyan-400/60 text-cyan-200'
                    : 'bg-[#0a1222] border-[#1a2b47] text-slate-400 hover:text-white hover:border-blue-500/40'
                }`}
              >
                {category}
              </button>
            );
          })}
        </div>
      </RevealBlock>

      {/* Accordion List */}
      <div className="space-y-3">
        {filteredFaqs.length === 0 ? (
          <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-8 text-center text-sm text-slate-400">
            No questions match &ldquo;{searchQuery}&rdquo;. Try another keyword or ask our Live AI
            Assistant below.
          </div>
        ) : (
          filteredFaqs.map((item) => {
            const isOpen = openId === item.id;
            return (
              <div
                key={item.id}
                className={`bg-[#0a1222] border rounded-lg overflow-hidden transition-colors ${
                  isOpen
                    ? 'border-cyan-400/50 shadow-[0_0_24px_rgba(34,211,238,0.08)]'
                    : 'border-[#1a2b47] hover:border-blue-500/40'
                }`}
              >
                <button
                  type="button"
                  aria-expanded={isOpen}
                  aria-controls={`faq-panel-${item.id}`}
                  onClick={() => setOpenId(isOpen ? null : item.id)}
                  className="w-full px-6 py-4 flex items-center justify-between gap-4 text-left cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-cyan-400"
                >
                  <div className="space-y-1 min-w-0">
                    <span className="block text-[11px] font-medium text-cyan-400/80">
                      {item.category}
                    </span>
                    <span className="block text-sm sm:text-base font-medium text-white">
                      {item.question}
                    </span>
                  </div>
                  <ChevronDown
                    aria-hidden="true"
                    className={`w-5 h-5 shrink-0 transition-transform duration-200 ${
                      isOpen ? 'rotate-180 text-cyan-300' : 'text-slate-400'
                    }`}
                  />
                </button>

                <AnimatePresence initial={false}>
                  {isOpen && (
                    <motion.div
                      id={`faq-panel-${item.id}`}
                      key="content"
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: 'auto', opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      transition={{ duration: 0.24, ease: [0.16, 1, 0.3, 1] }}
                      className="overflow-hidden"
                    >
                      <div className="px-6 pb-5 pt-1 text-sm text-slate-300 leading-relaxed border-t border-[#16243d]">
                        {item.answer}
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            );
          })
        )}
      </div>

      {/* Bottom Live AI Assistant CTA */}
      <RevealBlock
        delay={0.08}
        className="mt-10 text-center bg-[#070e1c] border border-[#1a2b47] rounded-lg p-6 flex flex-col sm:flex-row items-center justify-between gap-4"
      >
        <p className="text-sm text-slate-300 text-center sm:text-left">
          Need instant help in English, বাংলা, Arabic, Spanish, or another language?
        </p>
        <button
          type="button"
          onClick={handleOpenAssistant}
          className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer shadow-[0_0_20px_rgba(34,211,238,0.2)]"
        >
          <Bot className="w-4 h-4" />
          <span>Still have questions? Ask our Live AI Assistant</span>
        </button>
      </RevealBlock>
    </section>
  );
}
