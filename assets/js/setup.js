// Setup Modal System with Firebase Authentication - with 2FA support
(function() {
    let auth = null;
    let database = null;
    let firebaseInitialized = false;
    let authStateResolved = false;
    let currentAuthUser = null;

    async function initFirebase() {
        if (firebaseInitialized) return currentAuthUser;
        
        try {
            const { initializeApp } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-app.js");
            const { getAuth, onAuthStateChanged } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-auth.js");
            const { getDatabase } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-database.js");
            
            const firebaseConfig = {
                apiKey: "AIzaSyArQX2dyrFiZmLtYI4ynkXF809knO-VNbA",
                authDomain: "use-awps.firebaseapp.com",
                projectId: "use-awps",
                storageBucket: "use-awps.firebasestorage.app",
                messagingSenderId: "1092736533333",
                appId: "1:1092736533333:web:520e99bd9b25b17dc6e5dc",
                measurementId: "G-TB477GT7MB",
                databaseURL: "https://use-awps-default-rtdb.firebaseio.com"
            };
            
            const app = initializeApp(firebaseConfig);
            auth = getAuth(app);
            database = getDatabase(app);

            firebaseInitialized = true;
            
            return new Promise((resolve) => {
                const unsubscribe = onAuthStateChanged(auth, (user) => {
                    if (!authStateResolved) {
                        authStateResolved = true;
                        currentAuthUser = user;
                        
                        if (user) {
                            localStorage.setItem('userId', user.uid);
                            localStorage.setItem('userEmail', user.email || '');
                            localStorage.setItem('emailVerified', user.emailVerified.toString());
                            localStorage.setItem('isGuest', 'false');
                        } else {
                            const userId = localStorage.getItem('userId');
                            if (userId && userId.startsWith('guest_')) {
                                currentAuthUser = null;
                            } else {
                                localStorage.removeItem('userId');
                                localStorage.removeItem('userEmail');
                                localStorage.removeItem('emailVerified');
                                localStorage.removeItem('isGuest');
                            }
                        }
                        
                        resolve(user);
                        unsubscribe();
                    }
                }, (error) => {
                    console.error('Auth state error:', error);
                    authStateResolved = true;
                    resolve(null);
                    unsubscribe();
                });
            });
        } catch (error) {
            console.error('Firebase initialization error:', error);
            authStateResolved = true;
            return null;
        }
    }

    // ── Realtime Database helpers ──────────────────────────────────────────────

    // Saves user profile AND atomically claims the username in /usernames.
    // If the username is already taken the transaction aborts and returns false.
    async function saveUserProfile(userId, username, profilePictureBase64) {
        try {
            const { ref, set, get, remove } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-database.js");

            // 1. Claim the username slot atomically
            const usernameRef = ref(database, 'usernames/' + username);
            const existing = await get(usernameRef);
            if (existing.exists() && existing.val() !== userId) {
                // Already owned by someone else
                return false;
            }
            await set(usernameRef, userId);

            // 2. Write the user profile
            await set(ref(database, 'users/' + userId), {
                username,
                profilePicture: profilePictureBase64,
                createdAt: Date.now(),
            });

            localStorage.setItem('username', username);
            localStorage.setItem('hasProfilePicture', profilePictureBase64 !== 'default' ? 'true' : 'false');
            return true;
        } catch (error) {
            console.error('Error saving user profile:', error);
            return false;
        }
    }

    // Checks /usernames/{username} — O(1) lookup, no full-table scan needed.
    async function isUsernameTaken(username) {
        try {
            const { ref, get } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-database.js");
            const snap = await get(ref(database, 'usernames/' + username));
            // Taken if it exists and is owned by someone other than the current user
            if (!snap.exists()) return false;
            const userId = localStorage.getItem('userId');
            return snap.val() !== userId;
        } catch (error) {
            console.error('Error checking username:', error);
            return false;
        }
    }

    // ── userMeta helpers ───────────────────────────────────────────────────────
    async function fetchUserMeta(uid) {
        try {
            const { ref, get } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-database.js");
            const snap = await get(ref(database, 'userMeta/' + uid));
            return snap.exists() ? snap.val() : {};
        } catch (e) {
            console.error('fetchUserMeta error:', e);
            return {};
        }
    }

    // ── TOTP verification (RFC 6238) ───────────────────────────────────────────
    function base32Decode(s) {
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        s = s.replace(/=+$/, '').toUpperCase();
        let bits = 0, value = 0, out = [];
        for (let c of s) {
            const idx = alphabet.indexOf(c);
            if (idx === -1) continue;
            value = (value << 5) | idx;
            bits += 5;
            if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
        }
        return new Uint8Array(out);
    }

    async function verifyTotp(secret, userCode) {
        const keyBytes = base32Decode(secret);
        const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
        const counter = Math.floor(Date.now() / 1000 / 30);
        for (let delta = -1; delta <= 1; delta++) {
            const msg = new DataView(new ArrayBuffer(8));
            msg.setUint32(4, Math.floor(counter + delta), false);
            const sig = await crypto.subtle.sign('HMAC', key, msg.buffer);
            const arr = new Uint8Array(sig);
            const offset = arr[19] & 0xf;
            const code = ((arr[offset] & 0x7f) << 24 | arr[offset+1] << 16 | arr[offset+2] << 8 | arr[offset+3]) % 1000000;
            if (String(code).padStart(6, '0') === userCode.trim()) return true;
        }
        return false;
    }

    // ── Misc ───────────────────────────────────────────────────────────────────
    let visitCount = localStorage.getItem('visitCount');
    visitCount = visitCount ? parseInt(visitCount) + 1 : 1;
    localStorage.setItem('visitCount', visitCount);

    async function needsSetup() {
        const mobile = localStorage.getItem('mobile');
        const desktop = localStorage.getItem('desktop');
        const hasDeviceSelection = mobile !== null || desktop !== null;
        const user = await initFirebase();
        const userId = localStorage.getItem('userId');
        const isGuest = localStorage.getItem('isGuest') === 'true';
        if (user)              return !hasDeviceSelection;
        if (isGuest && userId) return !hasDeviceSelection;
        return true;
    }
    
    function getAuthStatus() {
        const userId      = localStorage.getItem('userId');
        const isGuest     = localStorage.getItem('isGuest') === 'true';
        const emailVerified = localStorage.getItem('emailVerified') === 'true';
        const mobile      = localStorage.getItem('mobile');
        const desktop     = localStorage.getItem('desktop');
        return {
            hasAuth: !!userId, isGuest,
            isFirebaseUser: userId && !isGuest,
            emailVerified,
            hasDevice: mobile !== null || desktop !== null,
            userId
        };
    }

    // ── Modal HTML ─────────────────────────────────────────────────────────────
    function createModal() {
        const modalHTML = `
            <div id="setup-modal" class="setup-modal">
                <div class="setup-modal-content">

                    <!-- Step 1: Welcome -->
                    <div class="setup-step" id="step-welcome">
                        <h2 class="setup-title">welcome to awp</h2>
                        <p class="setup-subtitle">setup your experience</p>
                        <button class="setup-btn" id="btn-continue-1">Continue</button>
                    </div>

                    <!-- Step 2: Account Setup -->
                    <div class="setup-step" id="step-account-password" style="display:none;">
                        <h2 class="setup-title" id="password-title">create your account</h2>
                        <div class="setup-form">
                            <input type="email" id="setup-email" placeholder="Email" class="setup-input">
                            <input type="password" id="setup-password" placeholder="Password (min 6 characters)" class="setup-input">
                            <div id="auth-error" class="auth-error" style="display:none;"></div>
                            <button class="setup-btn" id="btn-create-account">Create Account</button>
                            <button class="setup-btn-secondary" id="btn-toggle-signin">Already have an account? Sign In</button>
                            <button class="setup-btn-secondary" id="btn-forgot-password" style="display:none;">Forgot Password?</button>
                            <button class="setup-btn-secondary" id="btn-guest">Continue as Guest</button>
                        </div>
                    </div>

                    <!-- Step 3: Password Reset -->
                    <div class="setup-step" id="step-password-reset" style="display:none;">
                        <h2 class="setup-title">reset your password</h2>
                        <div class="setup-form">
                            <input type="email" id="reset-email" placeholder="Enter your email" class="setup-input">
                            <div id="auth-error-reset" class="auth-error" style="display:none;"></div>
                            <button class="setup-btn" id="btn-send-reset">Send Reset Link</button>
                            <button class="setup-btn-secondary" id="btn-back-signin">Back to Sign In</button>
                        </div>
                    </div>

                    <!-- Step 4: Email Verification -->
                    <div class="setup-step" id="step-verification" style="display:none;">
                        <h2 class="setup-title">check your email</h2>
                        <p class="setup-subtitle" id="verification-message">We've sent a verification email. Please check your inbox and verify your email.</p>
                        <div class="setup-form">
                            <div id="verification-status" class="auth-error" style="display:none;">Checking verification status...</div>
                            <button class="setup-btn-secondary" id="btn-resend-verification">Resend Email</button>
                        </div>
                    </div>

                    <!-- Step 5: Password Reset Sent -->
                    <div class="setup-step" id="step-reset-sent" style="display:none;">
                        <h2 class="setup-title">reset link sent!</h2>
                        <p class="setup-subtitle" id="reset-message">Check your email for a password reset link.</p>
                        <div class="setup-form">
                            <button class="setup-btn-secondary" id="btn-back-signin-2">Back to Sign In</button>
                        </div>
                    </div>

                    <!-- Step 6: 2FA Verification (sign-in only) -->
                    <div class="setup-step" id="step-2fa" style="display:none;">
                        <h2 class="setup-title">two-factor auth</h2>
                        <p class="setup-subtitle" style="font-size:16px; opacity:1;">Enter the 6-digit code from your authenticator app.</p>
                        <div class="setup-form">
                            <input type="text" id="tfa-login-code" class="setup-input tfa-code-input" placeholder="000000" maxlength="6" inputmode="numeric" autocomplete="one-time-code">
                            <div id="tfa-login-error" class="auth-error" style="display:none;"></div>
                            <button class="setup-btn" id="btn-verify-2fa">Verify</button>
                            <button class="setup-btn-secondary" id="btn-2fa-cancel">Cancel / Use Different Account</button>
                        </div>
                    </div>

                    <!-- Step 7: Profile Setup -->
                    <div class="setup-step" id="step-profile" style="display:none;">
                        <h2 class="setup-title">set up your profile</h2>
                        <div class="setup-form">
                            <div class="pfp-container">
                                <img id="pfp-preview" src="/assets/images/brand/pfp.jpg" class="pfp-preview" alt="Profile Picture">
                                <label for="pfp-upload" class="pfp-upload-label">
                                    <span id="pfp-upload-text">Upload Photo</span>
                                </label>
                                <input type="file" id="pfp-upload" accept="image/*" style="display:none;">
                                <button class="setup-btn-secondary" id="btn-remove-pfp" style="display:none; font-size:13px; padding:8px 16px;">Remove Photo</button>
                            </div>
                            <div class="username-wrapper">
                                <input type="text" id="setup-username" placeholder="Username (max 16 characters)" class="setup-input" maxlength="16">
                                <span id="username-char-count" class="char-count">0 / 16</span>
                            </div>
                            <div id="profile-error" class="auth-error" style="display:none;"></div>
                            <button class="setup-btn" id="btn-save-profile">Continue</button>
                        </div>
                    </div>

                    <!-- Step 8: Device Selection -->
                    <div class="setup-step" id="step-device" style="display:none;">
                        <h2 class="setup-title">select your device</h2>
                        <div class="setup-form">
                            <select id="device-select" class="setup-select">
                                <option value="" disabled selected>Choose your device</option>
                                <option value="mobile">mobile (ipad/phone)</option>
                                <option value="desktop">desktop (chromebook/computer)</option>
                            </select>
                            <button class="setup-btn" id="btn-complete-setup">Continue</button>
                        </div>
                    </div>

                    <!-- Step 9: Complete -->
                    <div class="setup-step" id="step-complete" style="display:none;">
                        <h2 class="setup-title">setup complete!</h2>
                        <p class="setup-subtitle">you're all set to go</p>
                        <button class="setup-btn" id="btn-close-modal">Get Started</button>
                    </div>

                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHTML);
    }

    // ── Styles ─────────────────────────────────────────────────────────────────
    function createStyles() {
        const style = document.createElement('style');
        style.textContent = `
            .setup-modal {
                position: fixed; top: 0; left: 0; width: 100%; height: 100%;
                background-color: rgba(0,0,0,0.8);
                display: flex; justify-content: center; align-items: center;
                z-index: 10000; opacity: 0;
                animation: fadeIn 0.5s ease forwards;
            }
            @keyframes fadeIn  { to { opacity: 1; } }
            @keyframes fadeOut { to { opacity: 0; } }
            @keyframes slideUp {
                from { opacity: 0; transform: translateY(20px); }
                to   { opacity: 1; transform: translateY(0); }
            }
            .setup-modal-content {
                background-color: rgb(25, 40, 32);
                border-radius: 15px; border: 1px solid rgb(70, 120, 85);
                padding: 50px 60px; max-width: 500px; width: 90%; text-align: center;
            }
            .setup-step {
                min-height: 250px; display: flex; flex-direction: column;
                justify-content: center; gap: 25px;
            }
            .setup-title {
                font-family: 'Montserrat', sans-serif; font-style: italic;
                color: rgb(225, 240, 230); font-size: 42px; margin: 0;
                animation: slideUp 0.6s ease forwards;
            }
            .setup-subtitle {
                font-family: 'Montserrat', sans-serif; color: rgb(225, 240, 230);
                font-size: 20px; margin: 0;
                animation: slideUp 0.6s ease 0.2s forwards; opacity: 0;
            }
            .setup-form {
                display: flex; flex-direction: column; gap: 15px;
                animation: slideUp 0.6s ease 0.2s forwards; opacity: 0;
            }
            .setup-input, .setup-select {
                font-family: 'Montserrat', sans-serif;
                background-color: rgb(35, 60, 45); color: rgb(225, 240, 230);
                border: 1px solid rgb(70, 120, 85); border-radius: 8px;
                padding: 15px; font-size: 16px; outline: none; transition: all 0.2s ease;
            }
            .setup-input:focus, .setup-select:focus {
                border-color: rgb(100, 150, 110); background-color: rgb(40, 70, 50);
            }
            .setup-input::placeholder { color: rgb(150, 180, 160); }
            .setup-select { cursor: pointer; }
            .setup-select option { background-color: rgb(35, 60, 45); color: rgb(225, 240, 230); }
            .setup-btn {
                font-family: 'Montserrat', sans-serif;
                background-color: rgb(35, 60, 45); color: rgb(225, 240, 230);
                border: 1px solid rgb(70, 120, 85); border-radius: 8px;
                padding: 15px 30px; font-size: 18px; cursor: pointer; transition: all 0.2s ease;
                animation: slideUp 0.6s ease 0.4s forwards; opacity: 0;
            }
            .setup-btn:hover { background-color: rgb(50, 85, 60); border-color: rgb(100, 150, 110); }
            .setup-btn:disabled { opacity: 0.5; cursor: not-allowed; }
            .setup-btn-secondary {
                font-family: 'Montserrat', sans-serif; background-color: transparent;
                color: rgb(180, 200, 190); border: 1px solid rgb(70, 120, 85);
                border-radius: 8px; padding: 12px 25px; font-size: 16px;
                cursor: pointer; transition: all 0.2s ease;
            }
            .setup-btn-secondary:hover { background-color: rgba(35,60,45,0.5); color: rgb(225,240,230); }
            .auth-error {
                font-family: 'Montserrat', sans-serif; color: rgb(255, 120, 120);
                font-size: 14px; padding: 10px;
                background-color: rgba(255,0,0,0.1); border: 1px solid rgba(255,120,120,0.3);
                border-radius: 6px; text-align: center;
            }
            .auth-success {
                font-family: 'Montserrat', sans-serif; color: rgb(120, 255, 150);
                font-size: 14px; padding: 10px;
                background-color: rgba(0,255,0,0.1); border: 1px solid rgba(120,255,150,0.3);
                border-radius: 6px; text-align: center;
            }
            .auth-info {
                font-family: 'Montserrat', sans-serif; color: rgb(150, 200, 255);
                font-size: 14px; padding: 10px;
                background-color: rgba(0,100,255,0.1); border: 1px solid rgba(150,200,255,0.3);
                border-radius: 6px; text-align: center;
            }
            .pfp-container { display: flex; flex-direction: column; align-items: center; gap: 10px; }
            .pfp-preview {
                width: 100px; height: 100px; border-radius: 50%; object-fit: cover;
                border: 2px solid rgb(70, 120, 85); background-color: rgb(35, 60, 45);
            }
            .pfp-upload-label {
                font-family: 'Montserrat', sans-serif; background-color: transparent;
                color: rgb(180, 200, 190); border: 1px solid rgb(70, 120, 85);
                border-radius: 8px; padding: 10px 20px; font-size: 14px;
                cursor: pointer; transition: all 0.2s ease; display: inline-block;
            }
            .pfp-upload-label:hover { background-color: rgba(35,60,45,0.5); color: rgb(225,240,230); }
            .username-wrapper { position: relative; display: flex; flex-direction: column; gap: 4px; }
            .char-count {
                font-family: 'Montserrat', sans-serif; font-size: 12px;
                color: rgb(150,180,160); text-align: right; padding-right: 4px; transition: color 0.2s ease;
            }
            .char-count.near-limit { color: rgb(255, 200, 100); }
            .char-count.at-limit   { color: rgb(255, 120, 120); }

            /* 2FA code input */
            .tfa-code-input {
                text-align: center; letter-spacing: 0.4em;
                font-size: 28px !important; font-weight: 600;
                padding: 18px 15px !important;
            }
            .tfa-code-input::placeholder { letter-spacing: 0.2em; font-size: 18px; font-weight: 400; }

            /* 2FA step shield icon */
            .tfa-shield {
                font-size: 48px; margin-bottom: -10px;
                animation: slideUp 0.6s ease forwards;
            }
        `;
        document.head.appendChild(style);
    }

    // ── Status helpers ─────────────────────────────────────────────────────────
    function showError(message, elementId = 'auth-error') {
        const el = document.getElementById(elementId);
        if (!el) return;
        el.textContent = message; el.className = 'auth-error'; el.style.display = 'block';
        setTimeout(() => { el.style.display = 'none'; }, 5000);
    }
    function showSuccess(message, elementId = 'auth-error') {
        const el = document.getElementById(elementId);
        if (!el) return;
        el.textContent = message; el.className = 'auth-success'; el.style.display = 'block';
    }
    function showInfo(message, elementId = 'auth-error') {
        const el = document.getElementById(elementId);
        if (!el) return;
        el.textContent = message; el.className = 'auth-info'; el.style.display = 'block';
    }

    // ── show/hide helpers ──────────────────────────────────────────────────────
    function showStep(id) { document.getElementById(id).style.display = 'flex'; }
    function hideStep(id) { document.getElementById(id).style.display = 'none'; }

    // ── Init ───────────────────────────────────────────────────────────────────
    async function initModal() {
        await initFirebase();
        createStyles();
        createModal();

        const modal = document.getElementById('setup-modal');
        let currentUserCredential  = null;
        let verificationCheckInterval = null;
        let isSignInMode  = false;
        let selectedPfpBase64 = null;
        // Holds the signed-in user during 2FA gate (before we commit to localStorage)
        let pendingFirebaseUser = null;

        const authStatus = getAuthStatus();
        if (authStatus.hasAuth && !authStatus.hasDevice) {
            hideStep('step-welcome');
            showStep('step-device');
        }

        // ── Step 1: Welcome ──────────────────────────────────────────────────
        document.getElementById('btn-continue-1').addEventListener('click', () => {
            hideStep('step-welcome');
            showStep('step-account-password');
        });

        // ── Toggle sign-in / create ──────────────────────────────────────────
        document.getElementById('btn-toggle-signin').addEventListener('click', () => {
            isSignInMode = !isSignInMode;
            document.getElementById('password-title').textContent       = isSignInMode ? 'sign in to your account' : 'create your account';
            document.getElementById('btn-create-account').textContent   = isSignInMode ? 'Sign In' : 'Create Account';
            document.getElementById('btn-toggle-signin').textContent    = isSignInMode ? "Don't have an account? Create One" : 'Already have an account? Sign In';
            document.getElementById('btn-forgot-password').style.display = isSignInMode ? 'block' : 'none';
            const e = document.getElementById('auth-error'); if (e) e.style.display = 'none';
        });

        // ── Forgot password ──────────────────────────────────────────────────
        document.getElementById('btn-forgot-password').addEventListener('click', () => {
            const email = document.getElementById('setup-email').value;
            if (email) document.getElementById('reset-email').value = email;
            hideStep('step-account-password');
            showStep('step-password-reset');
        });

        document.getElementById('btn-send-reset').addEventListener('click', async () => {
            const email = document.getElementById('reset-email').value;
            const btn   = document.getElementById('btn-send-reset');
            if (!email) { showError('Please enter your email address', 'auth-error-reset'); return; }
            btn.disabled = true; btn.textContent = 'Sending...';
            try {
                const { sendPasswordResetEmail } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-auth.js");
                await sendPasswordResetEmail(auth, email);
                btn.disabled = false; btn.textContent = 'Send Reset Link';
                hideStep('step-password-reset'); showStep('step-reset-sent');
                document.getElementById('reset-message').textContent =
                    `We've sent a password reset link to ${email}. Check your inbox.`;
            } catch (error) {
                btn.disabled = false; btn.textContent = 'Send Reset Link';
                const msgs = {
                    'auth/user-not-found':    'No account found with this email address.',
                    'auth/invalid-email':     'Please enter a valid email address.',
                    'auth/too-many-requests': 'Too many requests. Please try again later.',
                };
                showError(msgs[error.code] || 'Error: ' + error.message, 'auth-error-reset');
            }
        });

        document.getElementById('btn-back-signin').addEventListener('click', () => {
            hideStep('step-password-reset'); showStep('step-account-password');
            const e = document.getElementById('auth-error-reset'); if (e) e.style.display = 'none';
        });
        document.getElementById('btn-back-signin-2').addEventListener('click', () => {
            hideStep('step-reset-sent'); showStep('step-account-password');
        });

        // ── Email verification polling ────────────────────────────────────────
        function startVerificationCheck() {
            showInfo('Waiting for email verification...', 'verification-status');
            verificationCheckInterval = setInterval(async () => {
                try {
                    if (auth.currentUser) {
                        await auth.currentUser.reload();
                        if (auth.currentUser.emailVerified) {
                            clearInterval(verificationCheckInterval);
                            localStorage.setItem('emailVerified', 'true');
                            showSuccess('Email verified! Moving to profile setup...', 'verification-status');
                            setTimeout(() => {
                                hideStep('step-verification'); showStep('step-profile');
                            }, 1000);
                        }
                    }
                } catch (e) { console.error('Verification check error:', e); }
            }, 3000);
        }

        // ── Main auth button (create / sign-in) ──────────────────────────────
        document.getElementById('btn-create-account').addEventListener('click', async () => {
            const email    = document.getElementById('setup-email').value;
            const password = document.getElementById('setup-password').value;
            const btn      = document.getElementById('btn-create-account');

            if (!email || !password)               { showError('Please enter both email and password'); return; }
            if (!isSignInMode && password.length < 6) { showError('Password must be at least 6 characters'); return; }

            btn.disabled = true;
            btn.textContent = isSignInMode ? 'Signing In...' : 'Creating Account...';

            try {
                if (isSignInMode) {
                    // ── Sign In ──────────────────────────────────────────────
                    const { signInWithEmailAndPassword } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-auth.js");
                    const userCredential = await signInWithEmailAndPassword(auth, email, password);
                    const user = userCredential.user;

                    // Check 2FA before committing session
                    const meta = await fetchUserMeta(user.uid);

                    if (meta && meta.tfa2FAEnabled && meta.tfa2FASecret) {
                        // Gate: hold user reference, show 2FA step
                        pendingFirebaseUser = user;
                        hideStep('step-account-password');
                        showStep('step-2fa');
                        document.getElementById('tfa-login-code').value = '';
                        document.getElementById('tfa-login-error').style.display = 'none';
                        document.getElementById('tfa-login-code').focus();
                    } else {
                        // No 2FA — commit session immediately
                        commitSignIn(user);
                    }

                } else {
                    // ── Create Account ───────────────────────────────────────
                    const { createUserWithEmailAndPassword, sendEmailVerification } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-auth.js");
                    const userCredential = await createUserWithEmailAndPassword(auth, email, password);
                    currentUserCredential = userCredential;
                    await sendEmailVerification(userCredential.user);

                    localStorage.setItem('userId',        userCredential.user.uid);
                    localStorage.setItem('userEmail',     userCredential.user.email);
                    localStorage.setItem('emailVerified', 'false');
                    localStorage.setItem('isGuest',       'false');

                    hideStep('step-account-password');
                    showStep('step-verification');
                    document.getElementById('verification-message').textContent =
                        `We've sent a verification email to ${email}. Please check your inbox and click the link.`;
                    startVerificationCheck();
                }

            } catch (error) {
                btn.disabled = false;
                btn.textContent = isSignInMode ? 'Sign In' : 'Create Account';
                const msgs = {
                    'auth/email-already-in-use': 'This email is already registered. Please sign in instead.',
                    'auth/invalid-email':        'Please enter a valid email address.',
                    'auth/weak-password':        'Password is too weak. Please use a stronger password.',
                    'auth/user-not-found':       'No account found with this email. Please create an account.',
                    'auth/wrong-password':       'Incorrect password. Please try again.',
                    'auth/invalid-credential':   'Invalid email or password. Please try again.',
                };
                showError(msgs[error.code] || 'Error: ' + error.message);
            }
        });

        // ── 2FA verification step ─────────────────────────────────────────────
        document.getElementById('btn-verify-2fa').addEventListener('click', async () => {
            const btn  = document.getElementById('btn-verify-2fa');
            const code = document.getElementById('tfa-login-code').value.replace(/\s/g, '');

            if (!/^\d{6}$/.test(code)) {
                showError('Please enter a 6-digit code.', 'tfa-login-error'); return;
            }

            btn.disabled = true; btn.textContent = 'Verifying...';

            try {
                const meta = await fetchUserMeta(pendingFirebaseUser.uid);
                const valid = await verifyTotp(meta.tfa2FASecret, code);

                if (!valid) {
                    showError('Incorrect code. Check your authenticator and try again.', 'tfa-login-error');
                    btn.disabled = false; btn.textContent = 'Verify';
                    return;
                }

                // Code correct — commit the session
                commitSignIn(pendingFirebaseUser);
                pendingFirebaseUser = null;

            } catch (e) {
                console.error('2FA verify error:', e);
                showError('Something went wrong. Please try again.', 'tfa-login-error');
                btn.disabled = false; btn.textContent = 'Verify';
            }
        });

        // Allow submitting 2FA with Enter key
        document.getElementById('tfa-login-code').addEventListener('keydown', (e) => {
            if (e.key === 'Enter') document.getElementById('btn-verify-2fa').click();
        });

        // Cancel 2FA → sign out the pending user, go back to auth step
        document.getElementById('btn-2fa-cancel').addEventListener('click', async () => {
            if (pendingFirebaseUser) {
                try {
                    const { signOut } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-auth.js");
                    await signOut(auth);
                } catch(e) {}
                pendingFirebaseUser = null;
            }
            hideStep('step-2fa'); showStep('step-account-password');
            document.getElementById('tfa-login-error').style.display = 'none';
        });

        // ── Helper: commit a verified sign-in to localStorage + advance ───────
        function commitSignIn(user) {
            localStorage.setItem('userId',        user.uid);
            localStorage.setItem('userEmail',     user.email);
            localStorage.setItem('emailVerified', user.emailVerified.toString());
            localStorage.setItem('isGuest',       'false');

            const hasDevice = localStorage.getItem('mobile') || localStorage.getItem('desktop');
            hideStep('step-account-password');
            hideStep('step-2fa');

            if (hasDevice) {
                showStep('step-complete');
            } else {
                showStep('step-device');
            }

            // Re-enable the sign-in button in case it's still disabled
            const btn = document.getElementById('btn-create-account');
            if (btn) { btn.disabled = false; btn.textContent = 'Sign In'; }
        }

        // ── Resend verification ───────────────────────────────────────────────
        document.getElementById('btn-resend-verification').addEventListener('click', async () => {
            const btn = document.getElementById('btn-resend-verification');
            btn.disabled = true; btn.textContent = 'Sending...';
            try {
                const { sendEmailVerification } = await import("https://www.gstatic.com/firebasejs/12.9.0/firebase-auth.js");
                const target = (currentUserCredential && currentUserCredential.user) || auth.currentUser;
                if (target) await sendEmailVerification(target);
                showSuccess('Verification email sent!', 'verification-status');
            } catch (e) {
                showError('Error sending email: ' + e.message, 'verification-status');
            }
            setTimeout(() => { btn.disabled = false; btn.textContent = 'Resend Email'; }, 3000);
        });

        // ── Guest ─────────────────────────────────────────────────────────────
        document.getElementById('btn-guest').addEventListener('click', () => {
            localStorage.setItem('isGuest', 'true');
            localStorage.setItem('userId', 'guest_' + Date.now());
            hideStep('step-account-password');
            showStep('step-device');
        });

        // ── Profile setup ─────────────────────────────────────────────────────
        document.getElementById('pfp-upload').addEventListener('change', (e) => {
            const file = e.target.files[0];
            if (!file) return;
            if (!file.type.startsWith('image/')) { showError('Please select a valid image file.', 'profile-error'); return; }
            if (file.size > 5 * 1024 * 1024)     { showError('Image must be smaller than 5MB.', 'profile-error'); return; }
            const reader = new FileReader();
            reader.onload = (ev) => {
                selectedPfpBase64 = ev.target.result;
                document.getElementById('pfp-preview').src = selectedPfpBase64;
                document.getElementById('pfp-upload-text').textContent = 'Change Photo';
                document.getElementById('btn-remove-pfp').style.display = 'inline-block';
                const e = document.getElementById('profile-error'); if (e) e.style.display = 'none';
            };
            reader.onerror = () => showError('Error reading image file.', 'profile-error');
            reader.readAsDataURL(file);
        });

        document.getElementById('btn-remove-pfp').addEventListener('click', () => {
            selectedPfpBase64 = null;
            document.getElementById('pfp-preview').src = '/assets/images/brand/pfp.jpg';
            document.getElementById('pfp-upload-text').textContent = 'Upload Photo';
            document.getElementById('btn-remove-pfp').style.display = 'none';
            document.getElementById('pfp-upload').value = '';
        });

        document.getElementById('setup-username').addEventListener('input', (e) => {
            const len = e.target.value.length;
            const counter = document.getElementById('username-char-count');
            counter.textContent = `${len} / 16`;
            counter.classList.remove('near-limit', 'at-limit');
            if (len >= 16) counter.classList.add('at-limit');
            else if (len >= 12) counter.classList.add('near-limit');
        });

        document.getElementById('btn-save-profile').addEventListener('click', async () => {
            const username = document.getElementById('setup-username').value.trim();
            const btn      = document.getElementById('btn-save-profile');

            if (!username)                            { showError('Please enter a username.', 'profile-error'); return; }
            if (username.length < 3)                  { showError('Username must be at least 3 characters.', 'profile-error'); return; }
            if (username.length > 16)                 { showError('Username must be 16 characters or fewer.', 'profile-error'); return; }
            if (!/^[a-zA-Z0-9_]+$/.test(username))   { showError('Username can only contain letters, numbers, and underscores.', 'profile-error'); return; }

            btn.disabled = true; btn.textContent = 'Saving...';

            if (await isUsernameTaken(username)) {
                btn.disabled = false; btn.textContent = 'Continue';
                showError('That username is already taken. Please choose another.', 'profile-error');
                return;
            }

            const pfpToSave = selectedPfpBase64 || 'default';
            const userId    = localStorage.getItem('userId');
            if (!userId) {
                btn.disabled = false; btn.textContent = 'Continue';
                showError('No user session found. Please restart setup.', 'profile-error');
                return;
            }

            if (await saveUserProfile(userId, username, pfpToSave)) {
                hideStep('step-profile'); showStep('step-device');
            } else {
                btn.disabled = false; btn.textContent = 'Continue';
                showError('Failed to save profile. Please try again.', 'profile-error');
            }
        });

        // ── Device selection ──────────────────────────────────────────────────
        document.getElementById('btn-complete-setup').addEventListener('click', () => {
            const device = document.getElementById('device-select').value;
            if (!device) { alert('Please select a device'); return; }
            localStorage.setItem('mobile',   device === 'mobile'  ? 'true' : 'null');
            localStorage.setItem('desktop',  device === 'desktop' ? 'true' : 'null');
            hideStep('step-device'); showStep('step-complete');
        });

        // ── Close modal ───────────────────────────────────────────────────────
        document.getElementById('btn-close-modal').addEventListener('click', () => {
            if (verificationCheckInterval) clearInterval(verificationCheckInterval);
            modal.style.animation = 'none';
            void modal.offsetWidth;
            modal.style.animation = 'fadeOut 0.5s ease forwards';
            setTimeout(() => modal.remove(), 500);
        });
    }

    // ── Boot ───────────────────────────────────────────────────────────────────
    (async function() {
        const setupNeeded = await needsSetup();
        if (setupNeeded) {
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', initModal);
            } else {
                initModal();
            }
        }
    })();
})();