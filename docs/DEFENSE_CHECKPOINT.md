# SPIDER — Defense & Presentation Checkpoint

## 1. Pre-Defense Checklist (قائمة المراجعة قبل المناقشة)
1. **تشغيل جميع الخدمات والتأكد من صحتها**:
   - `docker compose ps`: تأكد أن `postgres`, `redis`, `api`, `worker`, `ops`, `scanners`, `zap`, `frontend` كلها `Up` / `healthy`.
   - `ollama list`: تأكد من وجود `nomic-embed-text:latest` و `dolphinlabs/llama3.2-3b-uncensored:latest`.
   - بيئات الاختبار الجاهزة للعرض المباشر (Demo):
     - **SPIDER UI**: `http://localhost:8080` (حساب `ahmed@spider.com`)
     - **OWASP Juice Shop**: `http://127.0.0.1:3000`
     - **DVWA**: `http://127.0.0.1:3001` (`admin` / `password` — وفي حالة تغيّر كلمة المرور بعد فحص CSRF، أعد ضبطها من `/setup.php`)
     - **SAST Multi-Language Lab**: `vuln code/sast-multifunction-lab.zip` (Node.js / PHP / Python)
2. **الاختبارات الآلية (Live Verification)**:
   - `/tmp/v/bin/python -m pytest -q` داخل `backend/` (**71 passed**).
   - تذكّر أن ملفات `knowledge_base/external/new_door_*.jsonl` مستبعدة من Git (`.gitignore`) لحجمها الكبير (~176MB) بينما `top10` و `cybernative` مرفوعة ومثبتة.
3. **سيناريو العرض العملي (Demo Flow)**:
   - افتح واجهة **SPIDER // AI ASSISTANT PENTESTER** (`http://localhost:8080`).
   - أظهر تدفق الشات التفاعلي: الترحيب باسم المستخدم -> اختيار `DAST` / `SAST` / `Combined` -> تحديد الـ Scope (`URL` + `Subdomains Wildcard`) -> اختيار اللغة (`Node.js` / `PHP` / `Python`) -> تمرير الجلسة (`Cookie` / `User+Pass`) -> عرض ملفي النتائج (`File 1: Steps Log` و `File 2: Findings, Payloads & Solutions`) + تصدير `report.html`.

---

## 2. بالإثبات: ما الفرق بين SPIDER وأي Framework تجميع أدوات (Tool-Wrapper)؟

| المعيار | Tool-Wrapper تقليدي (تشغيل Nuclei/SQLmap/ZAP فقط) | **SPIDER** (بالإثبات من الكود) |
| :--- | :--- | :--- |
| **1. التحقق ومنع False Positives** | يطبع مخرجات الأدوات كما هي؛ أي انعكاس نصي يُحسب XSS وأي خطأ 500 يُحسب SQLi. | [`backend/app/dast/verifiers.py`](../backend/app/dast/verifiers.py): يشترط تكرار النتيجة في **محاولتين مستقلتين** (`run_a`, `run_b`) + **Negative Control** (`control_hit == False`) + إثبات تنفيذ فعلي (`execution_confirmed` لـ XSS عبر Playwright، و `sql_execution_proven` لـ SQLi عبر boolean differential). |
| **2. عزل الجلسات والـ Scope** | الأدوات قد تسرّب الكوكيز أو تتبع redirects خارج النطاق أو تضرب مسارات مدمرة. | [`backend/app/sessions.py`](../backend/app/sessions.py) + [`backend/app/scope.py`](../backend/app/scope.py) + [`backend/app/egress.py`](../backend/app/egress.py): تشفير Fernet للأسرار، عدم إرسال الهيدر إلا عند تطابق `canonical_origin(target_url) == ident.origin`، مسح الأسرار بعد انتهاء الفحص، و `EgressProxy` يفرض الـ Scope وحد المعدل على كل طلب HTTP و Playwright. |
| **3. تنسيق الذكاء الاصطناعي المنضبط (Bounded AI)** | Prompt حر قد يهلوس مسارات أو أدلة غير موجودة أو يتأثر بـ Prompt Injection داخل صفحة الهدف. | [`backend/app/workflows/runner.py`](../backend/app/workflows/runner.py) + [`backend/app/agents/contracts.py`](../backend/app/agents/contracts.py): LangGraph بسقف ميزانية (`TOTAL_LLM_BUDGET = 100`, `RESERVED_FINAL_LLM_BUDGET = 20`)، عزل البيانات غير الموثوقة داخل `<UNTRUSTED_DATA>`، تحقق دلالي (`SemanticValidationError`) يرفض أي `evidence_id` أو `candidate` مختلق، مع Fallback حتمي عند تعطل LLM. |
| **4. التوصيات الموثّقة بـ RAG محلي** | نصائح عامة من ذاكرة الموديل بدون مراجع أو أمثلة كود دقيقة. | [`backend/app/rag.py`](../backend/app/rag.py): بحث دلالي محلي عبر `nomic-embed-text` و ChromaDB على OWASP Top 10 (2021/2025) + CyberNative + New Door CVEs (`270` مقطع خارجي + بحث متدفق) مع إلزام الاستشهاد بـ `chunk_id` حقيقي. |
| **5. الشفافية في التغطية (Honest Coverage)** | يعرض 0 ثغرات وكأن الموقع آمن 100%. | [`backend/app/dast/__init__.py`](../backend/app/dast/__init__.py): مصفوفة تغطية صريحة تميّز بين `Confirmed` و `Inconclusive` و `no_indicator` و `not_applicable` و `EXTERNAL_UNVERIFIABLE` (مثل A04 Insecure Design و A09 Security Logging). |
| **6. الجمع بين DAST + SAST متعدد اللغات** | أداة DAST فقط أو SAST فقط. | يدعم DAST (شاملاً SPA DOM XSS و Stored XSS و SQLi و CMDi و LFI و API Mass Assignment/CORS) + SAST عبر Tree-sitter/Semgrep/Bandit لـ **Node.js و PHP و Python**. |
