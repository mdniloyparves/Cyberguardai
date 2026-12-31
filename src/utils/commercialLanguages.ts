export type CommercialLanguageCode = 'en' | 'bn' | 'es' | 'fr' | 'de' | 'ar' | 'ja';

export interface CommercialLanguageOption {
  code: CommercialLanguageCode;
  label: string;
  nativeLabel: string;
  speechLang: string;
  langPrefix: string;
  preferredFemalePatterns: RegExp[];
}

export const COMMERCIAL_LANGUAGES: readonly CommercialLanguageOption[] = [
  {
    code: 'en',
    label: 'English',
    nativeLabel: 'English',
    speechLang: 'en-US',
    langPrefix: 'en',
    preferredFemalePatterns: [
      /google uk english female/i,
      /zira/i,
      /samantha/i,
      /victoria/i,
      /female/i,
      /\b(aria|jenny|sonia|libby|karen|moira|serena|susan|tessa|kate|allison|ava|emma|claire|hazel|natasha|fiona|veena)\b/i,
    ],
  },
  {
    code: 'bn',
    label: 'Bengali',
    nativeLabel: 'বাংলা',
    speechLang: 'bn-BD',
    langPrefix: 'bn',
    preferredFemalePatterns: [/nabanita/i, /tanishaa/i, /google.*bangla/i, /female/i, /bengali/i],
  },
  {
    code: 'es',
    label: 'Spanish',
    nativeLabel: 'Español',
    speechLang: 'es-ES',
    langPrefix: 'es',
    preferredFemalePatterns: [/google español/i, /monica|mónica|paulina|helena|sabina|elvira|dalia/i, /female/i],
  },
  {
    code: 'fr',
    label: 'French',
    nativeLabel: 'Français',
    speechLang: 'fr-FR',
    langPrefix: 'fr',
    preferredFemalePatterns: [/google français/i, /amelie|amélie|audrey|denise|hortense|julie|celine/i, /female/i],
  },
  {
    code: 'de',
    label: 'German',
    nativeLabel: 'Deutsch',
    speechLang: 'de-DE',
    langPrefix: 'de',
    preferredFemalePatterns: [/google deutsch/i, /anna|hedda|katja|petra|marlene|vicki/i, /female/i],
  },
  {
    code: 'ar',
    label: 'Arabic',
    nativeLabel: 'العربية',
    speechLang: 'ar-SA',
    langPrefix: 'ar',
    preferredFemalePatterns: [/zariyah|salma|laila|hoda|fatima|amira/i, /female/i],
  },
  {
    code: 'ja',
    label: 'Japanese',
    nativeLabel: '日本語',
    speechLang: 'ja-JP',
    langPrefix: 'ja',
    preferredFemalePatterns: [/google 日本語/i, /kyoko|haruka|nanami|ayumi|sayaka/i, /female/i],
  },
];

export const COMMERCIAL_LANGUAGE_MAP: Record<CommercialLanguageCode, CommercialLanguageOption> =
  COMMERCIAL_LANGUAGES.reduce(
    (acc, item) => {
      acc[item.code] = item;
      return acc;
    },
    {} as Record<CommercialLanguageCode, CommercialLanguageOption>,
  );

export type CommercialSceneId =
  | 'intro'
  | 'agentshield'
  | 'code-audit'
  | 'cloudguard'
  | 'vibe-code'
  | 'phishguard'
  | 'promptguard'
  | 'webguard'
  | 'attacksurface'
  | 'botblocker'
  | 'darkweb'
  | 'outro';

export const COMMERCIAL_SCRIPTS_BY_LANG: Record<
  CommercialLanguageCode,
  Record<CommercialSceneId, string>
> = {
  en: {
    intro:
      'Cyber threats evolve every second. Meet CyberGuard AI—ten autonomous security engines in one unified shield.',
    agentshield:
      'AgentShieldAI. Sandboxing and permission control for autonomous AI agents.',
    'code-audit':
      'Code Audit. Deep AI source-code scanning to fix vulnerabilities before deployment.',
    cloudguard:
      'CloudGuardAI. Real-time multi-cloud security and misconfiguration alerts.',
    'vibe-code':
      'Vibe-Code Maintenance and Security. Continuous patching and hardening for AI-built apps.',
    phishguard:
      'PhishGuardAI. Stopping AI phishing, spoofing, and deepfake scams.',
    promptguard:
      'PromptGuardAI. Defending your LLMs against prompt injection and data leaks.',
    webguard:
      'WebGuardAI. Twenty-four-seven intelligent firewall blocking zero-day attacks.',
    attacksurface:
      'AttackSurfaceAI. Continuous external asset discovery and exposure monitoring.',
    botblocker:
      'BotBlockerAI. Stopping malicious scrapers, credential stuffing, and DDoS bots.',
    darkweb:
      'DarkWeb Watchdog. Twenty-four-seven dark web monitoring for leaked passwords and data.',
    outro:
      'One platform. Total defense. Start your free trial today with CyberGuard AI.',
  },
  bn: {
    intro:
      'সাইবার হুমকি প্রতি সেকেন্ডে বদলাচ্ছে। পরিচিত হোন CyberGuard AI-এর সাথে—একটি একক ঢালে দশটি স্বয়ংক্রিয় নিরাপত্তা ইঞ্জিন।',
    agentshield:
      'AgentShieldAI। স্বয়ংক্রিয় এআই এজেন্টদের জন্য স্যান্ডবক্সিং এবং অনুমতি নিয়ন্ত্রণ।',
    'code-audit':
      'Code Audit। ডিপ্লয়মেন্টের আগেই দুর্বলতা শনাক্ত ও সমাধানের জন্য গভীর এআই সোর্স-কোড স্ক্যানিং।',
    cloudguard:
      'CloudGuardAI। রিয়েল-টাইম মাল্টি-ক্লাউড নিরাপত্তা এবং মিসকনফিগারেশন অ্যালার্ট।',
    'vibe-code':
      'Vibe-Code Maintenance and Security। এআই-নির্মিত অ্যাপের জন্য নিরবচ্ছিন্ন প্যাচিং ও হার্ডেনিং।',
    phishguard:
      'PhishGuardAI। এআই ফিশিং, স্পুফিং এবং ডিপফেক প্রতারণা প্রতিরোধ।',
    promptguard:
      'PromptGuardAI। প্রম্পট ইনজেকশন ও ডেটা ফাঁস থেকে আপনার এলএলএম মডেলকে সুরক্ষা।',
    webguard:
      'WebGuardAI। জিরো-ডে আক্রমণ রুখতে চব্বিশ ঘণ্টা বুদ্ধিমান ফায়ারওয়াল সুরক্ষা।',
    attacksurface:
      'AttackSurfaceAI। বাহ্যিক সম্পদ অনুসন্ধান এবং ঝুঁকি পর্যবেক্ষণ।',
    botblocker:
      'BotBlockerAI। ক্ষতিকর স্ক্র্যাপার, ক্রেডেনশিয়াল স্টাফিং এবং ডিডস বট প্রতিরোধ।',
    darkweb:
      'DarkWeb Watchdog। ফাঁস হওয়া পাসওয়ার্ড ও ডেটার জন্য চব্বিশ ঘণ্টা ডার্ক ওয়েব পর্যবেক্ষণ।',
    outro:
      'একটি প্ল্যাটফর্ম। সম্পূর্ণ সুরক্ষা। আজই CyberGuard AI-এ আপনার ফ্রি ট্রায়াল শুরু করুন।',
  },
  es: {
    intro:
      'Las ciberamenazas evolucionan cada segundo. Conoce CyberGuard AI: diez motores de seguridad autónomos en un solo escudo unificado.',
    agentshield:
      'AgentShieldAI. Aislamiento y control de permisos para agentes de IA autónomos.',
    'code-audit':
      'Code Audit. Escaneo profundo de código fuente con IA para corregir vulnerabilidades antes del despliegue.',
    cloudguard:
      'CloudGuardAI. Seguridad multinube en tiempo real y alertas de configuración errónea.',
    'vibe-code':
      'Vibe-Code Maintenance and Security. Parches continuos y refuerzo para aplicaciones creadas con IA.',
    phishguard:
      'PhishGuardAI. Deteniendo phishing con IA, suplantación y estafas deepfake.',
    promptguard:
      'PromptGuardAI. Defendiendo tus modelos LLM contra inyección de prompts y fugas de datos.',
    webguard:
      'WebGuardAI. Firewall inteligente las veinticuatro horas bloqueando ataques de día cero.',
    attacksurface:
      'AttackSurfaceAI. Descubrimiento continuo de activos externos y monitoreo de exposición.',
    botblocker:
      'BotBlockerAI. Deteniendo scrapers maliciosos, ataques de credenciales y bots DDoS.',
    darkweb:
      'DarkWeb Watchdog. Monitoreo constante de la dark web para detectar contraseñas y datos filtrados.',
    outro:
      'Una plataforma. Defensa total. Comienza tu prueba gratuita hoy con CyberGuard AI.',
  },
  fr: {
    intro:
      'Les cybermenaces évoluent chaque seconde. Découvrez CyberGuard AI : dix moteurs de sécurité autonomes réunis dans un bouclier unique.',
    agentshield:
      'AgentShieldAI. Isolation et contrôle des permissions pour les agents IA autonomes.',
    'code-audit':
      'Code Audit. Analyse approfondie du code source par IA pour corriger les failles avant le déploiement.',
    cloudguard:
      'CloudGuardAI. Sécurité multi-cloud en temps réel et alertes de mauvaise configuration.',
    'vibe-code':
      'Vibe-Code Maintenance and Security. Correctifs continus et durcissement pour les applications générées par IA.',
    phishguard:
      'PhishGuardAI. Blocage du phishing IA, de l’usurpation et des fraudes deepfake.',
    promptguard:
      'PromptGuardAI. Protection de vos LLM contre l’injection de prompts et les fuites de données.',
    webguard:
      'WebGuardAI. Pare-feu intelligent vingt-quatre heures sur vingt-quatre bloquant les attaques zero-day.',
    attacksurface:
      'AttackSurfaceAI. Découverte continue des actifs externes et surveillance d’exposition.',
    botblocker:
      'BotBlockerAI. Blocage des scrapers malveillants, du bourrage d’identifiants et des bots DDoS.',
    darkweb:
      'DarkWeb Watchdog. Surveillance continue du dark web pour les mots de passe et données divulgués.',
    outro:
      'Une seule plateforme. Une défense totale. Démarrez votre essai gratuit aujourd’hui avec CyberGuard AI.',
  },
  de: {
    intro:
      'Cyberbedrohungen entwickeln sich jede Sekunde weiter. Entdecken Sie CyberGuard AI: zehn autonome Sicherheits-Engines in einem vereinten Schutzschild.',
    agentshield:
      'AgentShieldAI. Sandboxing und Berechtigungskontrolle für autonome KI-Agenten.',
    'code-audit':
      'Code Audit. Tiefgehendes KI-Quellcode-Scanning zur Behebung von Schwachstellen vor dem Deployment.',
    cloudguard:
      'CloudGuardAI. Echtzeit-Multi-Cloud-Sicherheit und Fehlkonfigurations-Warnungen.',
    'vibe-code':
      'Vibe-Code Maintenance and Security. Kontinuierliches Patching und Härten für KI-generierte Apps.',
    phishguard:
      'PhishGuardAI. Stoppt KI-Phishing, Spoofing und Deepfake-Betrug.',
    promptguard:
      'PromptGuardAI. Schützt Ihre LLMs vor Prompt-Injection und Datenlecks.',
    webguard:
      'WebGuardAI. Rund-um-die-Uhr-Firewall gegen Zero-Day-Angriffe.',
    attacksurface:
      'AttackSurfaceAI. Kontinuierliche Erkennung externer Assets und Expositions-Überwachung.',
    botblocker:
      'BotBlockerAI. Stoppt bösartige Scraper, Credential Stuffing und DDoS-Bots.',
    darkweb:
      'DarkWeb Watchdog. Rund-um-die-Uhr-Überwachung des Dark Web auf geleakte Passwörter und Daten.',
    outro:
      'Eine Plattform. Totaler Schutz. Starten Sie noch heute Ihre kostenlose Testversion mit CyberGuard AI.',
  },
  ar: {
    intro:
      'تتطور التهديدات السيبرانية كل ثانية. تعرّف على CyberGuard AI: عشرة محركات أمان ذكية في درع واحد متكامل.',
    agentshield:
      'AgentShieldAI. عزل بيئي وتحكم في الصلاحيات لوكلاء الذكاء الاصطناعي المستقلين.',
    'code-audit':
      'Code Audit. فحص عميق للشيفرة المصدرية بالذكاء الاصطناعي لإصلاح الثغرات قبل النشر.',
    cloudguard:
      'CloudGuardAI. أمان متعدد السحابات في الوقت الفعلي وتنبيهات أخطاء الإعداد.',
    'vibe-code':
      'Vibe-Code Maintenance and Security. تحديث مستمر وتحصين للتطبيقات المبنية بالذكاء الاصطناعي.',
    phishguard:
      'PhishGuardAI. إيقاف التصيد الاحتيالي والانتحال والتزييف العميق.',
    promptguard:
      'PromptGuardAI. حماية نماذج الذكاء الاصطناعي من حقن الأوامر وتسريب البيانات.',
    webguard:
      'WebGuardAI. جدار حماية ذكي على مدار الساعة لصد هجمات اليوم الصفر.',
    attacksurface:
      'AttackSurfaceAI. اكتشاف مستمر للأصول الخارجية ومراقبة نقاط التعرض.',
    botblocker:
      'BotBlockerAI. إيقاف برامج الكشط الخبيثة وهجمات حشو بيانات الدخول وبوتات حجب الخدمة.',
    darkweb:
      'DarkWeb Watchdog. مراقبة الويب المظلم على مدار الساعة لكشف كلمات المرور والبيانات المسربة.',
    outro:
      'منصة واحدة. دفاع شامل. ابدأ تجربتك المجانية اليوم مع CyberGuard AI.',
  },
  ja: {
    intro:
      'サイバー脅威は毎秒進化しています。CyberGuard AI。十の自律型セキュリティエンジンをひとつの統合シールドに。',
    agentshield:
      'AgentShieldAI。自律型AIエージェントのためのサンドボックスと権限管理。',
    'code-audit':
      'Code Audit。デプロイ前に脆弱性を修正する高度なAIソースコードスキャン。',
    cloudguard:
      'CloudGuardAI。リアルタイムのマルチクラウドセキュリティと設定ミス検知。',
    'vibe-code':
      'Vibe-Code Maintenance and Security。AI開発アプリの継続的なパッチ適用と強化。',
    phishguard:
      'PhishGuardAI。AIフィッシング、なりすまし、ディープフェイク詐欺を遮断。',
    promptguard:
      'PromptGuardAI。プロンプトインジェクションとデータ漏洩からLLMを保護。',
    webguard:
      'WebGuardAI。ゼロデイ攻撃を二十四時間ブロックするインテリジェントWAF。',
    attacksurface:
      'AttackSurfaceAI。外部資産の継続的な検出と公開リスク監視。',
    botblocker:
      'BotBlockerAI。悪質なスクレイパー、クレデンシャルスタッフィング、DDoSボットを遮断。',
    darkweb:
      'DarkWeb Watchdog。漏洩パスワードやデータを二十四時間ダークウェブで監視。',
    outro:
      'ひとつのプラットフォーム。完全な防御。今すぐCyberGuard AIの無料トライアルを始めましょう。',
  },
};
