# SNMP Tools Setup Guide

## For Windows:

### Install SNMP Tools:
1. Download and install Net-SNMP from: https://sourceforge.net/projects/net-snmp/files/net-snmp%20binaries/5.7-binaries/
2. Or use Chocolatey: `choco install snmp`
3. Or use WSL (Windows Subsystem for Linux) and install snmp tools there

### Alternative for Windows:
If you can't install SNMP tools, the API will still work but will show sample data with a note.

## For Linux (Ubuntu/Debian):
```bash
sudo apt-get update
sudo apt-get install snmp snmp-mibs-downloader
```

## For macOS:
```bash
brew install net-snmp
```

## For CentOS/RHEL:
```bash
sudo yum install net-snmp-utils
# or for newer versions:
sudo dnf install net-snmp-utils
```

## Testing SNMP:
After installation, test with:
```bash
snmpwalk -v2c -c public 192.168.1.1 1.3.6.1.2.1.1
```

## Common SNMP OIDs:
- `1.3.6.1.2.1.1` - System information
- `1.3.6.1.2.1.2` - Interface information
- `1.3.6.1.2.1.4` - IP information
- `1.3.6.1.2.1.6` - TCP information
- `1.3.6.1.2.1.7` - UDP information

## Note:
If SNMP tools are not installed, the API will return sample data with a note indicating that SNMP tools are not available. 

الرسالة واضحة: nvm غير مثبت على جهازك، لذلك الأوامر لا تعمل.

سأرشدك خطوة بخطوة لتثبيت nvm على ويندوز، ثم نثبت Node.js 20، وبعدها نكمل حل مشكلة المشروع.

---

## 1. تثبيت nvm على ويندوز

1. افتح هذا الرابط في المتصفح:
   [صفحة تحميل nvm لـ Windows](https://github.com/coreybutler/nvm-windows/releases)

2. قم بتنزيل الملف المسمى:  
   **nvm-setup.exe**

3. شغّل ملف التثبيت واتبع الخطوات الافتراضية حتى النهاية.

4. بعد انتهاء التثبيت، أغلق كل نوافذ PowerShell أو CMD المفتوحة، ثم افتح نافذة جديدة.

---

## 2. تثبيت Node.js 20 باستخدام nvm

في نافذة PowerShell جديدة، نفذ الأوامر التالية واحدًا تلو الآخر:
```
nvm install 20
nvm use 20
node -v
```
يجب أن تظهر لك نسخة node 20.x.x

---

## 3. أكمل معي بعد هذه الخطوات
إذا واجهت أي مشكلة أثناء التثبيت أو ظهرت رسالة خطأ، أرسلها لي فورًا وسأساعدك مباشرة.

هل تمكنت من تثبيت nvm؟ إذا نعم، أخبرني حتى نكمل الخطوات التالية (تثبيت الحزم وتشغيل المشروع). 

الآن أنت داخل الـ REPL الخاص بـ Node.js (أي أنك كتبت الأمر node فقط)، وهذا يعني أن Node.js نفسه أصبح متوفرًا على جهازك، لكنك ما زلت بحاجة إلى التأكد من أن npm متوفر أيضًا، وأنك تستخدم الإصدار المناسب (يفضل 20 وليس 22).

### خطواتك القادمة:

1. **اخرج من الـ REPL**  
   اكتب:
   ```
   .exit
   ```
   أو اضغط `Ctrl + C` مرتين حتى تعود لسطر الأوامر (PS ... >).

2. **تحقق من وجود npm**  
   اكتب:
   ```
   npm -v
   ```
   إذا ظهرت لك نسخة npm، فهذا جيد.

3. **تحقق من إصدار node**  
   اكتب:
   ```
   node -v
   ```
   إذا ظهرت لك v22.17.0، فهذا يعني أنك ما زلت على الإصدار 22.

---

### إذا كنت تريد استخدام Node.js 20 (الموصى به):

- إذا كان nvm يعمل لديك، نفذ:
  ```
  nvm install 20
  nvm use 20
  node -v
  npm -v
  ```
- إذا لم تستطع تشغيل nvm، يمكنك الاكتفاء مؤقتًا بـ node 22، لكن قد تواجه مشاكل مع بعض الحزم.

---

### بعد التأكد من وجود npm وnode:

1. انتقل لمجلد المشروع:
   ```
   cd C:\Users\Abo_Khaled\Desktop\project\code
   ```

2. ثبّت الحزم:
   ```
   npm install
   ```

3. شغّل المشروع:
   ```
   npm start
   ```

---

**إذا ظهرت أي رسالة خطأ في أي خطوة، انسخها هنا وسأساعدك فورًا.**  
هل ترغب أن أتابع معك خطوة بخطوة بعد كل أمر؟ 