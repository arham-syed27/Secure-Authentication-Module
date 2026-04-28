// Simulated Virtual Disk / Database
const FILE_SYSTEM = JSON.parse(localStorage.getItem('os_file_system')) || {};

function saveToDisk() {
    localStorage.setItem('os_file_system', JSON.stringify(FILE_SYSTEM));
}

// OS Constants
const MAX_ATTEMPTS = 3;
let currentAttempts = 0;
let generatedOTP = null;

// DOM Elements
const termLogger = document.getElementById('term-log');
const memUser = document.getElementById('mem-user');
const memPass = document.getElementById('mem-pass');
const memSalt = document.getElementById('mem-salt');
const memHash = document.getElementById('mem-hash');
const sysOtp = document.getElementById('sys-otp');
const attemptBlocks = document.querySelectorAll('.block');

// Utility: Write to Terminal
function osLog(msg, type = "info") {
    const el = document.createElement('div');
    el.className = `log-line ${type === 'error' ? 'log-error' : type === 'warn' ? 'log-warn' : ''}`;
    
    const timestamp = new Date().toISOString().split('T')[1].slice(0,8);
    el.innerText = `[${timestamp}] OS_SYS: ${msg}`;
    
    termLogger.appendChild(el);
    termLogger.scrollTop = termLogger.scrollHeight;
}

// Utility: Memory Visualization
function updateMemory(id, value, isSensitive = false) {
    const el = document.getElementById(id);
    el.innerText = value;
    if(isSensitive) {
        el.style.color = '#ff4b4b'; // Red for sensitive
    } else {
        el.style.color = '#66fcf1';
    }
}

// Utility: Memory Scrubbing (Wiping RAM)
function scrubMemory(rawElId, domElId) {
    const domEl = document.getElementById(domElId);
    let original = document.getElementById(rawElId).value;
    
    // UI Visualization of memory being zeroed out
    osLog(`Initiating sys_mem_scrub() on pointer ${rawElId}...`, 'warn');
    domEl.innerText = '0x00000000 (WIPED)';
    domEl.style.color = '#555';
    
    // Actually clear the input field
    document.getElementById(rawElId).value = "";
}

// Crypto API wrappers using CryptoJS (File protocol safe)
function generateSalt() {
    return CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex);
}

function hashPassword(password, salt) {
    return CryptoJS.SHA256(salt + password).toString(CryptoJS.enc.Hex);
}

// ------------------------------
// REGISTRATION PROCESS
// ------------------------------
document.getElementById('btn-register').addEventListener('click', () => {
    const user = document.getElementById('reg-user').value.trim();
    const pass = document.getElementById('reg-pass').value;

    if(!user || !pass) {
        osLog('Register FAILED: Buffer Underflow (Missing inputs)', 'error');
        return;
    }

    osLog(`Allocating heap space for new user: ${user}`);
    updateMemory('mem-user', user);
    updateMemory('mem-pass', '*'.repeat(pass.length), true);

    setTimeout(() => {
        const salt = generateSalt();
        updateMemory('mem-salt', salt);
        osLog(`System generated cryptographically secure Salt: ${salt.substring(0,8)}...`);

        const hash = hashPassword(pass, salt);
        updateMemory('mem-hash', hash.substring(0, 16) + '...');
        osLog(`SHA-256 Digest calculated.`);

        // Store in Virtual Disk
        FILE_SYSTEM[user] = { salt: salt, hash: hash };
        saveToDisk();
        osLog(`[Filesystem] Committed user ${user} to permanent simulated volume.`);

        // Visual memory wiping
        scrubMemory('reg-pass', 'mem-pass');
        document.getElementById('reg-user').value = '';
        
        alert(`Account created for ${user}! You can now switch to the Login tab.`);
    }, 800);
});

// ------------------------------
// LOGIN & MFA PROCESS
// ------------------------------
function updateAttemptBlocks() {
    attemptBlocks.forEach((block, index) => {
        if(index < currentAttempts) {
            block.classList.add('failed');
        } else {
            block.classList.remove('failed');
        }
    });
}

document.getElementById('btn-login').addEventListener('click', () => {
    const user = document.getElementById('login-user').value.trim();
    const pass = document.getElementById('login-pass').value;

    if(currentAttempts >= MAX_ATTEMPTS) {
        osLog(`SECURITY LOCKOUT: Process halted for user ${user}.`, 'error');
        alert("Maximum login threshold reached. Process Locked.");
        return;
    }

    if(!FILE_SYSTEM[user]) {
        osLog(`Login ERROR: Segmentation Fault (User ${user} not found)`, 'error');
        return;
    }

    osLog(`Fetching filesystem indices for ${user}...`);
    updateMemory('mem-user', user);
    updateMemory('mem-pass', '*'.repeat(pass.length), true);

    setTimeout(() => {
        const record = FILE_SYSTEM[user];
        updateMemory('mem-salt', record.salt);
        
        const computedHash = hashPassword(pass, record.salt);
        updateMemory('mem-hash', computedHash.substring(0,16) + '...');

        if(computedHash === record.hash) {
            osLog(`Hash match successful! Verification passed.`, 'success');
            
            // Generate OTP Process
            generatedOTP = Math.floor(100000 + Math.random() * 900000);
            sysOtp.innerText = generatedOTP;
            
            osLog(`Dispatching Signal: SIG_AUTH_OTP -> Value: ${generatedOTP}`, 'warn');
            
            document.getElementById('mfa-section').classList.remove('hidden');
            document.getElementById('mfa-section').style.animation = "fadeIn 0.5s ease";
            document.getElementById('btn-login').style.display = 'none';

        } else {
            currentAttempts++;
            updateAttemptBlocks();
            osLog(`Hash mismatch! Attempt ${currentAttempts}/${MAX_ATTEMPTS}`, 'error');
        }

        // Scrub pass
        scrubMemory('login-pass', 'mem-pass');
    }, 800);
});

document.getElementById('btn-mfa').addEventListener('click', () => {
    const inputOtp = document.getElementById('mfa-otp').value;
    osLog(`Verifying OTP Token: ${inputOtp}`);

    if(parseInt(inputOtp) === generatedOTP) {
        osLog('Authentication fully resolved! GRANTING ACCESS.', 'success');
        sysOtp.style.color = '#4cd137';
        alert("Authentication Successful. OS Access Granted.");
        
        // Reset view via reload
        setTimeout(() => location.reload(), 2000);
    } else {
        osLog('OTP Token Invalid. Request Denied.', 'error');
    }
});

// Tab Switching
document.getElementById('tab-register').addEventListener('click', (e) => {
    e.target.classList.add('active');
    document.getElementById('tab-login').classList.remove('active');
    document.getElementById('view-register').classList.add('active');
    document.getElementById('view-login').classList.remove('active');
});

document.getElementById('tab-login').addEventListener('click', (e) => {
    e.target.classList.add('active');
    document.getElementById('tab-register').classList.remove('active');
    document.getElementById('view-login').classList.add('active');
    document.getElementById('view-register').classList.remove('active');
});
