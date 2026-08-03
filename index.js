const winston = require('winston');
require('winston-syslog').Syslog;

const dgram = require('dgram');
const server = dgram.createSocket('udp4');

const os = require('os');

// ฟังก์ชันดึง IP Address หลักของเครื่อง
function getLocalIP() {
    const interfaces = os.networkInterfaces();
    for (const devName in interfaces) {
        const iface = interfaces[devName];
        for (let i = 0; i < iface.length; i++) {
            const alias = iface[i];
            // กรองหา IPv4 ที่ไม่ใช่ loopback (127.0.0.1)
            if (alias.family === 'IPv4' && alias.address !== '127.0.0.1' && !alias.internal) {
                return alias.address;
            }
        }
    }
    return '127.0.0.1'; // ค่าเริ่มต้นถ้าหาไม่เจอ
}

// ใช้งาน:
const currentIP = getLocalIP();

// ฟังก์ชันสำหรับแยกข้อมูล CEF
function parseCefSyslog(message) {
    const text = message.toString().trim();
    
    // 1. ตรวจสอบว่าเป็นข้อความ CEF หรือไม่ (ค้นหาคำว่า CEF:0)
    const cefIndex = text.indexOf('CEF:0|');
    if (cefIndex === -1) {
        return { type: 'Standard Syslog', raw: text }; // ถ้าไม่ใช่ CEF ให้คืนค่าเดิมกลับไป
    }

    // 2. ดึงเฉพาะส่วนของ CEF ออกมา (ตัด Header ของ Syslog ทิ้งไป)
    const cefString = text.substring(cefIndex);
    
    // 3. แยกส่วนประกอบหลักด้วยเครื่องหมาย | (จำกัดแค่ 7 ช่องแรกเพื่อรักษา Extension ไว้)
    const parts = cefString.split('|');
    
    // ถ้าโครงสร้างไม่ครบตามมาตรฐาน CEF เบื้องต้น
    if (parts.length < 8) {
         return { type: 'Invalid CEF', raw: text };
    }

    // 4. นำข้อมูลหลักมาเก็บเป็น Object
    const cefData = {
        type: 'CEF',
        version: parts[0].replace('CEF:', ''),
        vendor: parts[1],
        product: parts[2],
        versionProduct: parts[3],
        eventId: parts[4],
        eventName: parts[5],
        severity: parts[6],
        extensions: {}
    };

    // 5. ส่วนที่ 7 (index 7) ขึ้นไปคือ Extension ทั้งหมด (รวมกลับด้วย | เผื่อใน Extension มี |)
    const extensionString = parts.slice(7).join('|').trim();

    // 6. แกะ Extension ที่เป็น Key=Value
    if (extensionString) {
        // ใช้ Regex เพื่อจับ Key=Value (รองรับ Value ที่มีช่องว่างด้วย)
        // รูปแบบคือ: คีย์ (ไม่มีช่องว่างหรือ =) ตามด้วย = แล้วตามด้วยค่าจนกว่าจะเจอช่องว่างที่ตามด้วยคีย์อื่น
        const extMatches = extensionString.matchAll(/([a-zA-Z0-9_]+)=([^=]+)(?=\s+[a-zA-Z0-9_]+=|$)/g);
        
        for (const match of extMatches) {
            const key = match[1];
            const value = match[2].trim();
            cefData.extensions[key] = value;
        }
    }

    return cefData;
}

const cefFormatter = winston.format.printf((info) => {
    // แยกส่วนประกอบ
    // info.message จะได้ค่า 'Failed Login Attempt'
    // ข้อมูลที่เหลือจะอยู่ใน info ตัวเอง
    const { level, message, timestamp, ...ext } = info;

    // ลบค่าที่ไม่จำเป็นออกจาก ext เพื่อไม่ให้ไปปนกับ CEF Header
    delete ext.level;
    delete ext.message;
    delete ext.timestamp;

    // จัดการ Header (ถ้าใน ext ไม่มี ให้ใช้ค่า default)
    const vendor = ext.vendor || 'Smart Automation';
    const product = ext.product || 'Kiosk WIFI';
    const version = ext.version || '1.0.0';
    const eventId = ext.eventId || '100';
    const eventName = ext.eventName || message || 'General Event';
    const severity = ext.severity || '7';

    // ลบ Header keys ออกจาก ext เพื่อเหลือไว้แต่ Extension จริงๆ
    ['vendor', 'product', 'version', 'eventId', 'eventName', 'severity'].forEach(k => delete ext[k]);

    // Escape และแปลงเป็น String
    const escapeCEF = (str) => {
        if (typeof str !== 'string') str = String(str);
        return str.replace(/\\/g, '\\\\').replace(/=/g, '\\=').replace(/\|/g, '\\|');
    };

    const extString = Object.entries(ext)
        .filter(([_, v]) => v !== undefined && v !== null)
        .map(([k, v]) => `${k}=${escapeCEF(v)}`)
        .join(' ');

    return `CEF:0|${vendor}|${product}|${version}|${eventId}|${eventName}|${severity}|${extString}`;
});

//ตั้งค่า Logger
const logger = winston.createLogger({
    levels: winston.config.syslog.levels, // เพิ่มส่วนนี้เพื่อให้รู้จักระดับ syslog
    transports: [
        new winston.transports.Syslog({
            // host: '10.10.26.14',
            // host: '127.0.0.1',
            // host: '10.10.46.4',
            port: 518,
            protocol: 'udp',
            app_name: 'Kiosk_WIFI',
            facility: 'local0',
            format: winston.format.combine(cefFormatter) 
        }),
        new winston.transports.Console({
            format: winston.format.simple()
        })
    ]
});

// สร้างฟังก์ชันสุ่ม Event ID สั้นๆ
const generateEventId = () => 'UID-' + Math.floor(Math.random() * 1000000);

// logger.warning('User Register Kiosk WIFI', {
//     vendor: 'Smart Automation',
//     product: 'Kiosk WIFI',
//     eventId: generateEventId(),
//     eventName: 'User Register Kiosk WIFI',
//     severity: '7',
//     src: currentIP,
//     suser: 'user',
//     userName: 'zoo266220001',
//     IDcard: "1548965325698",
//     Passport: ' ',
//     NameAndSurname: 'นิรมัท ปานประกอบ',
//     Phone: '0856231478',
//     msg: 'Registration successful.'
// });

server.on('error', (err) => {
  console.log(`Server error:\n${err.stack}`);
  server.close();
});

server.on('message', (msg, rinfo) => {
  console.log(`\n[ได้รับ Log จาก ${rinfo.address}:${rinfo.port}]`);
  console.log(msg.toString()); // ปริ้นท์ข้อความ Syslog/CEF ออกมาดู

  // แปลงและแสดงผล
  const parsedData = parseCefSyslog(msg);
  
  if (parsedData.type === 'CEF') {
      console.log(`📝 ประเภท Log: CEF Format`);
      console.log(`🏢 ผู้สร้าง: ${parsedData.vendor} / ${parsedData.product}`);
      console.log(`🚨 เหตุการณ์: [${parsedData.eventId}] ${parsedData.eventName} (ความรุนแรง: ${parsedData.severity})`);
      
      console.log(`\n📦 ข้อมูล Extensions:`);
      // แสดงเฉพาะ Object ของ Extension
      console.table(parsedData.extensions); 
      
  } else {
      console.log(`📝 ประเภท Log: ${parsedData.type}`);
      console.log(`📄 ข้อความดิบ: ${parsedData.raw}`);
  }
  console.log(`=================================================`);
});

server.on('listening', () => {
  const address = server.address();
  console.log(`✅ Smart_dev Syslog Receiver (CEF Parser) รอรับข้อมูลที่พอร์ต ${address.port}...`);
});

// เปิดรับที่พอร์ต 518 (อาจต้องใช้สิทธิ์ Admin/Root บนบาง OS) หรือเปลี่ยนเป็นพอร์ตอื่นชั่วคราวเช่น 1514
server.bind(518);