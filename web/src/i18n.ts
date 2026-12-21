export type Lang = "en" | "fa";

// English is the key; Persian translations below. Missing keys fall back to English.
const fa: Record<string, string> = {
  // header / common
  "Nodes": "نودها",
  "Transports": "روش‌های انتقال",
  "Traffic": "ترافیک",
  "Log out": "خروج",
  "Theme": "پوسته",
  "Language": "زبان",
  "Save": "ذخیره",
  "Saved": "ذخیره شد",
  "Cancel": "انصراف",
  "Checking...": "در حال بررسی...",
  "Copied": "کپی شد",

  // system ribbon
  "SERVER CPU": "پردازنده‌ی سرور",
  "SERVER RAM": "رم سرور",
  "STMINI": "STMINI",
  "cores": "هسته",
  "load": "بار",
  "up": "روشن",
  "conns": "اتصال",

  // add node
  "NODE NAME": "نام نود",
  "REMOTE SERVER IP": "آی‌پی سرور خارج",
  "FORWARDED PORTS": "پورت‌های فوروارد",
  "Add Node": "افزودن نود",
  "Name, IP and at least one port are required.": "نام، آی‌پی و حداقل یک پورت لازم است.",
  "REMOTE NODES": "نودهای خارج",
  "No nodes yet. Add the remote server above.": "هنوز نودی نیست. سرور خارج را بالا اضافه کن.",

  // node card
  "Copy Install Command": "کپی دستور نصب",
  "Run this one line as root on the remote server.": "این یک خط را با root روی سرور خارج اجرا کن.",
  "Pause": "توقف",
  "Resume": "ادامه",
  "Delete": "حذف",
  "Delete this node? Its ports are released and the remote side stops working.":
    "این نود حذف شود؟ پورت‌هایش آزاد می‌شود و سمت خارج از کار می‌افتد.",
  "CONNECTED": "متصل",
  "TESTING": "در حال تست",
  "WAITING": "در انتظار نصب",
  "RETRY SCHEDULED": "تلاش دوباره",
  "PAUSED": "متوقف",
  "Synced": "همگام",
  "Waiting for remote sync": "در انتظار همگام‌سازی خارج",
  "TODAY": "امروز",
  "USAGE": "مصرف",
  "port busy on node": "پورت اشغال در نود",
  "Port busy on the remote server": "پورت روی سرور خارج اشغال است",
  "Another program uses this port on the remote server. Change it in the Transports tab.": "برنامه‌ی دیگری روی سرور خارج از این پورت استفاده می‌کند. از تب روش‌های انتقال عوضش کن.",
  "CARRIER PORT (ON THE REMOTE SERVER)": "پورت روش (روی سرور خارج)",
  "Live speed": "سرعت لحظه‌ای",
  "Today": "امروز",
  "This month": "این ماه",
  "Total": "کل",
  "Connections": "اتصال‌ها",
  "open now": "باز در این لحظه",
  "Port": "پورت",
  "Method": "روش",
  "Now on": "روش فعلی",
  "Used": "مصرف",
  "MONTH": "این ماه",
  "TOTAL": "کل",
  "CONNS": "اتصال‌ها",
  "CARRIERS": "روش‌ها",
  "Warm": "گرم",
  "warm methods": "روش گرم",
  "Kept connected and checked every few minutes. 1 = one method at a time.":
    "همیشه آماده و هر چند دقیقه چک می‌شوند. ۱ یعنی فقط یک روش در لحظه.",
  "down": "قطع",
  "not checked": "چک نشده",
  "disabled": "غیرفعال",
  "PORTS": "پورت‌ها",
  "No ports yet": "هنوز پورتی نیست",
  "BUSY": "اشغال",
  "Another program is using this port on this server": "برنامه‌ی دیگری روی این سرور از این پورت استفاده می‌کند",
  "Save Ports": "ذخیره‌ی پورت‌ها",
  "Ports saved. The remote node updates on its own.": "پورت‌ها ذخیره شد. نود خارج خودش به‌روز می‌شود.",
  "Auto": "خودکار",
  "Pin": "فقط",
  "Pin + fallback": "اول",
  "via": "از",
  "Carrier": "روش",
  "Auto: best live method, new connections spread over methods with similar latency.":
    "خودکار: بهترین روش زنده؛ اتصال‌های جدید بین روش‌های با تأخیر نزدیک پخش می‌شوند.",

  // transports tab
  "NODE": "نود",
  "Forwarded ports are shared by all methods and edited in the Nodes tab.":
    "پورت‌های فوروارد بین همه‌ی روش‌ها مشترک است و در تب نودها ویرایش می‌شود.",
  "CARRIER PORT": "پورت روش",
  "SNI": "SNI",
  "WEBSOCKET PATH": "مسیر WebSocket",
  "REALITY TARGET": "مقصد REALITY",
  "REALITY SNI": "SNI برای REALITY",
  "SPEED LIMIT (MB/s, 0 = unlimited)": "محدودیت سرعت (مگابایت/ثانیه، ۰ = نامحدود)",
  "Test": "تست",
  "Last test": "آخرین تست",
  "ok": "موفق",
  "failed": "ناموفق",
  "Enable or disable this method for this node": "فعال یا غیرفعال کردن این روش برای این نود",
  "No nodes yet.": "هنوز نودی نیست.",
  "Saved. The remote node receives it automatically.": "ذخیره شد. نود خارج خودکار دریافت می‌کند.",

  // traffic tab
  "Daily traffic": "ترافیک روزانه",
  "7 days": "۷ روز",
  "30 days": "۳۰ روز",
  "Received": "دریافت",
  "Sent": "ارسال",
  "No data yet": "هنوز داده‌ای نیست",
  "Per node": "به تفکیک نود",
  "Upload": "آپلود",
  "Download": "دانلود",
  "Live": "لحظه‌ای",

  // method notes
  "No TLS or SNI on the wire, no fixed bytes; first choice": "بدون TLS و SNI، بدون بایت ثابت؛ انتخاب اول",
  "Raw TCP/UDP packets; for networks where normal connections struggle":
    "بسته‌ی خام TCP/UDP؛ برای شبکه‌هایی که اتصال عادی مشکل دارد",
  "WebSocket over TLS; works through a CDN": "WebSocket روی TLS؛ از CDN رد می‌شود",
  "UDP-based, fast, carries UDP": "روی UDP، سریع، حمل UDP",
  "Scanners only see the real target site": "اسکنر فقط سایت واقعی مقصد را می‌بیند",
};

export function makeT(lang: Lang) {
  return (s: string) => (lang === "fa" ? fa[s] ?? s : s);
}

export function toFaDigits(s: string): string {
  return s.replace(/[0-9]/g, (d) => "۰۱۲۳۴۵۶۷۸۹"[Number(d)]);
}
