# WinAudit

> أداة تقييم أمان Windows — فحص رفع الصلاحيات، كشف ثغرات SMB، ومراجعة إعدادات التصليب، مكتوبة بلغة Python

---

## نظرة عامة

WinAudit أداة Python مخصصة لتقييم الوضع الأمني لأنظمة Windows. تُؤتمت كشف الثغرات الشائعة التي تُكتشف خلال اختبارات الاختراق الاحترافية، وتُنتج تقارير قابلة للتنفيذ مع سكريبتات إصلاح جاهزة.

**مبنية على نتائج حقيقية:** الفحوصات المضمّنة مستخرجة من تقييم أمني منظّم على هدف Windows 10 أظهر:

- استعراض بيانات المستخدمين عبر خدمة SMB دون أي بيانات اعتماد
- تنفيذ payload عن بُعد من حساب مستخدم عادي
- رفع الصلاحيات إلى `NT AUTHORITY\SYSTEM` عبر ثغرة AlwaysInstallElevated

---

## المميزات

- فحص الشبكة باستخدام nmap مع تمييز الخدمات عالية الخطورة
- كشف تعرّض SMB وثغرة EternalBlue (MS17-010)
- فحوصات رفع الصلاحيات المحلية:
  - AlwaysInstallElevated
  - مستوى إعداد UAC
  - AutoAdminLogon مع كلمة مرور مخزنة في الـ registry
- فحوصات إعدادات التصليب:
  - حالة Windows Defender والحماية الفورية
  - حالة جدار حماية Windows
  - تمكين/تعطيل SMBv1
  - تقييد استعراض SID بشكل مجهول
- تقارير بصيغ text وJSON وHTML
- سكريبتات PowerShell لإصلاح كل ثغرة
- لا تعتمد على مكتبات خارجية لتشغيل الفحوصات الأساسية

---

## البدء

### المتطلبات

- Python 3.10 أو أحدث
- `nmap` (للفحص عن بُعد فقط)

### التثبيت

```bash
git clone https://github.com/aleensaljohani-1999/winaudit.git
cd winaudit
pip install -e .
```

للتطوير:
```bash
pip install -e ".[dev]"
```

---

## الاستخدام

### فحص عن بُعد (من Kali Linux أو أي جهاز مُقيِّم)

```bash
winaudit scan 192.168.1.38
winaudit scan 192.168.1.38 --aggressive
winaudit scan 192.168.1.38 --format json --output report.json
winaudit scan 192.168.1.38 --format html --output report.html
```

### فحص محلي (تشغيله مباشرة على جهاز Windows المُستهدف)

```bash
winaudit local
winaudit local --format html --output audit_result.html
```

### كمكتبة Python

```python
from winaudit.core.privesc import PrivEscChecker
from winaudit.models import AssessmentReport
from winaudit.report import ReportGenerator

priv = PrivEscChecker()
result = priv.check()
for finding in result.findings:
    print(f"[{finding.severity.value}] {finding.id}: {finding.title}")
```

---

## سكريبتات الإصلاح

| السكريبت | الثغرة المعالجة |
|----------|----------------|
| `fix_always_install_elevated.ps1` | رفع الصلاحيات إلى SYSTEM عبر MSI |
| `disable_smb1.ps1` | تعطيل SMBv1 / الوقاية من EternalBlue |
| `restrict_smb_access.ps1` | تقييد الوصول إلى SMB ومنع الاستعراض المجهول |
| `enable_defender.ps1` | تفعيل الحماية الفورية من Windows Defender |

جميع السكريبتات تتطلب صلاحيات المدير (Administrator) وتدعم `-WhatIf` للمعاينة:
```powershell
.\scripts\fix_always_install_elevated.ps1 -WhatIf
```

---

## تشغيل الاختبارات

```bash
pip install -e ".[dev]"
pytest tests/ -v --cov=winaudit --cov-report=term-missing
```

---

## الوثائق

- [منهجية التقييم](docs/Methodology.md)
- [مرجع النتائج](docs/Findings.md)
- [نموذج التهديد](docs/ThreatModel.md)

---

## الاستخدام الأخلاقي

هذه الأداة مخصصة لـ:
- اختبارات الاختراق المُصرَّح بها رسمياً
- مراجعات الأمان الداخلية على أنظمة تملكها أو حصلت على إذن صريح باختبارها
- البحث الأمني والتعليم

لا تستخدم هذه الأداة على أنظمة لا تملك تصريحاً مكتوباً باختبارها.

---

## الرخصة

MIT — انظر [LICENSE](LICENSE).
