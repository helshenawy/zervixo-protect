# zx-protect

**أداة تلخبيط لكود PHP — ليست تشفيراً.**
A PHP source **obfuscator**. It is **not encryption**: the output is still PHP that a determined programmer can read.

## الاستخدام / Usage
```
php protect.php <folder>                 # in place
php protect.php <source> <new-output>    # a copy
php protect.php --help
php tests/run.php                        # self-test (the obfuscator)
php loader/test/run.php                  # self-test (the loader - needs the VS Build Tools toolchain)
```

## ماذا تفعل / What it does
| تفعل | لا تفعل |
|---|---|
| تزيل التعليقات | لا تشفّر ولا تمنع القراءة |
| تغيّر أسماء المتغيرات الداخلية | لا تغيّر أسماء الأصناف والدوال والخصائص والمعاملات |
| تحوّل النصوص لرموز (`--strings`) | لا تربط بجهاز ولا تحمي ترخيصاً |
| تتوقف إذا فشل أي ملف | لا تعالج قوالب Blade ولا `vendor/` |

Anything that reaches variables by name (`compact`, `extract`, `get_defined_vars`, `$$x`, `eval`, `include`) leaves that whole function untouched.

## قبل بيعها / Before selling it
- سوّقها باسمها: «تلخبيط» لا «تشفير». ادعاء أنها تشفير يعرّضك لمطالبات العملاء.
- أدوات تلخبيط مجانية موجودة، فقيمتها في سهولة الاستخدام والأمان مع Laravel.
- أرفق ترخيص PHP-Parser (انظر THIRD-PARTY.md).
- شروط الاستخدام وإخلاء المسؤولية يكتبها محامٍ.
- لم تُجرَّب إلا على PHP 8.4 وويندوز وكود Zervixo.

## المرحلة الثانية: تشفير حقيقي (`loader/`)
`loader/` فيها Loader حقيقي (Zend extension بلغة C) + `encrypt.php` (تشفير وقت البناء) + `reencrypt.php` (يشتغل مرة في `local:install`، بعد ما يُعرف جهاز العميل، يعيد تشفير كل ملف بمفتاح خاص بالجهاز ده ويمسح المفتاح العام).

**يحتاج لكل إصدار:** `generate_key.php` (مفتاح جديد)، حقن المفتاح العام الحقيقي بدل `@@TRUSTED_KEYS@@`، `build.bat`، `encrypt.php` على النسخة المبنية.

**اتعمل فيه، وأكيد:**
- الترخيص بيتفحص لكل request (مش مرة واحدة لعمر الـworker)، مع طبقة أمان إضافية بـtick counter (مش ساعة الجهاز، عشان محدش يلاعب بيها).
- دعم انتهاء صلاحية الترخيص (`expires_at`) — مفيد لتراخيص تجريبية/subscriptions، وموقّع فمحدش يعدّله.
- فيه فحص دفاعي: لو مفتاح الإصدار داخل الـDLL طلع صفر بالغلط (بناء ناقص)، الـLoader يرفض يشتغل بدل ما يشفّر بمفتاح معروف للكل.
- الأوبفسكيتور (`protect.php`) اتجرّب فعليًا على مكتبة PHP حقيقية متعددة الملفات (271 ملف، nikic/php-parser) — مش بس ملف تجريبي واحد. النتيجة طابقت الأصل 100% (نفس الـAST ونفس الناتج) بـ/بدون `--strings`.

**حدود معروفة، بصراحة:**
- مفتاح الإصدار نفسه داخل ملف الـLoader، مقسّم بـXOR بس — ده يصعّب فحص سريع، ومش يمنع تحليل فعلي للملف.
- مفيش anti-debug متقدم، فيه بس فحص إن Xdebug ما يكونش شغال. مفيش virtualization ولا تشفير bytecode زي ionCube — ده قرار مقصود، مش حد تقني.
- `reencrypt.php` لازم يتربط بـ`local:install` في مستودع زيرفيكسو نفسه — ده لسه مش متكامل.
- الـLoader نفسه (التشفير/الترخيص) لسه مجرَّب على ملف اختباري واحد بس، مش على مشروع كامل حقيقي.
