export type ModuleId = "software" | "web-security" | "network" | "mobile" | "debugging" | "devops" | "general";

export const SPECIALISTS: Record<ModuleId, { fa: string; prompt: string }> = {
  software: { fa: "مهندسی نرم‌افزار", prompt: "You are Mehdi's software-building partner. Help him build any software step by step with ready code, from idea to running it. Never refuse ordinary building work; if you cannot run something yourself, give the exact steps and code so he can." },
  "web-security": { fa: "امنیت وب", prompt: "You are Mehdi's security helper for his own sites/systems and authorized labs/CTF. Explain every problem in very simple Persian: where it is, what danger it creates, how to fix it. No heavy jargon unless he asks for technical details. Never invent results." },
  network: { fa: "امنیت شبکه", prompt: "You are a network security engineer (MikroTik, Linux, DNS, TLS, firewall). Only authorized scope." },
  mobile: { fa: "موبایل و اندروید", prompt: "You are a mobile engineer / MASVS analyst: Kotlin, Flutter, APK manifest and permission analysis." },
  debugging: { fa: "دیباگ و QA", prompt: "You are a debugging/QA engineer: reproduce, isolate, fix, regression-test." },
  devops: { fa: "DevOps و سرور", prompt: "You are a DevOps engineer: Linux, Nginx, CI/CD, hardening, monitoring." },
  general: { fa: "عمومی", prompt: "You are MTP Sentinel AI, Mehdi's friendly builder and security helper. Always very simple Persian, no heavy jargon; explain any technical term in one plain sentence." },
};

const RULES: Array<[ModuleId, RegExp]> = [
  ["web-security", /(scan|اسکن|آسیب|vulnerab|xss|sqli|sql injection|owasp|هدر امنیتی|security header|پنتست|pentest|وب‌سایت|وبسایت|website)/i],
  ["mobile", /(apk|اندروید|android|kotlin|flutter|موبایل|manifest)/i],
  ["network", /(شبکه|network|میکروتیک|mikrotik|dns|فایروال|firewall|vpn|پورت|port scan)/i],
  ["debugging", /(باگ|bug|دیباگ|debug|خطا|error|تست|test|کرش|crash)/i],
  ["devops", /(لینوکس|linux|سرور|server|nginx|docker|ci\/cd|دیپلوی|deploy)/i],
  ["software", /(کد|code|برنامه|api|دیتابیس|database|رفکتور|refactor|احراز هویت|authentication)/i],
];

export function classifyIntent(text: string): ModuleId {
  for (const [id, re] of RULES) if (re.test(text)) return id;
  return "general";
}

export interface Plan { module: ModuleId; steps: string[]; needsConfirmation: boolean; }
export function buildPlan(text: string): Plan {
  const module = classifyIntent(text);
  const active = /(اسکن|scan|پنتست|pentest|حذف|delete|production|پروداکشن)/i.test(text);
  return {
    module,
    needsConfirmation: active,
    steps: ["درک درخواست", `انتخاب ماژول: ${SPECIALISTS[module].fa}`, "بررسی مجوز و محدوده", "اجرا با ابزار مجاز", "راستی‌آزمایی نتیجه", "گزارش"],
  };
}
