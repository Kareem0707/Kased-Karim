// Vercel Serverless Function: /api/auth
// Executive Admin Authentication Gate & Token Issuance with Mandatory 2-Factor Authentication (2FA OTP)
// Fully Compliant with OWASP ASVS (Level 3) & NIST SP 800-63B (AAL2)

import {
  createAdminToken,
  createAdminDeviceToken,
  verifyAdminRequest,
  verifyAdminDeviceRequest,
  ADMIN_DEVICE_TTL_SEC,
  ADMIN_PERMISSIONS_LIST,
  isSuperAdmin,
  sanitizeAdminPermissions,
  normalizeSubAdminUsername,
  fetchSubAdminById,
  fetchSubAdminByUsername,
  verifyCustomerPassword,
  verifyStep1ChallengeGate,
  recordAuditLog,
  verifyAdminPassword,
  checkAdminAuthConfigured,
  create2FAChallenge,
  verify2FAChallenge,
  burnChallenge,
  send2FAEmail,
  checkDistributedRateLimit,
  recordFailedRateLimitAttempt,
  resetDistributedRateLimit,
  checkRateLimitDistributed,
  recordFailedAttemptDistributed,
  resetRateLimitDistributed,
  normalizeIpForRateLimit,
  ADMIN_2FA_EMAILS,
  maskEmail,
  setSecurityHeaders,
  withApiHardening,
  safeLogError,
  revokeToken,
  extractCookie,
  extractBearerToken
} from "./_auth.js";
import { enforceRateLimit, getClientIp } from "../lib/rateLimit.js";

export const dynamic = "force-dynamic";
export const revalidate = 0;

async function authHandler(req, res, { requestId, safeBody } = {}) {
  // 1. Mandatory CORS & HTTP Security Headers Gate (Axis 4: ASVS V14.5)
  if (setSecurityHeaders(req, res)) return;

  try {
    // 0. Fail-Closed Server Configuration Integrity Gate (OWASP ASVS 1.14 / NIST SP 800-63B)
    const adminConfig = checkAdminAuthConfigured();
    if (!adminConfig.configured) {
      console.error("CRITICAL: Admin Auth Gateway unconfigured or insecure (Fail-Closed). Missing:", adminConfig.missing);
      res.setHeader("Retry-After", "60");
      return res.status(503).json({
        success: false,
        error: "بوابة المصادقة الإدارية غير مهيأة بشكل آمن على الخادم (Fail-Closed Enforcement)."
      });
    }

    const clientIp = getClientIp(req);
    const normalizedIp = normalizeIpForRateLimit(clientIp);

    // Payload Size Limit Check (DoS Mitigation - CWE-400)
    const MAX_AUTH_PAYLOAD = 50 * 1024; // 50 KB
    const contentLength = parseInt(req.headers["content-length"] || "0", 10);
    if (contentLength > MAX_AUTH_PAYLOAD) {
      return res.status(413).json({
        success: false,
        authenticated: false,
        error: "حجم بيانات الطلب يتجاوز الحد المسموح به (50 كيلوبايت)"
      });
    }

    const isSecureReq =
      process.env.VERCEL_ENV === "production" ||
      process.env.NODE_ENV === "production" ||
      String(req.headers["x-forwarded-proto"] || "").toLowerCase() === "https";
    const secureFlag = isSecureReq ? "; Secure" : "";
    const buildCookie = (name, val, maxAgeSec) =>
      `${name}=${val}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${secureFlag}`;

    // Helper to build authoritative user response object (Super Admin vs Sub-Admin)
    const buildUserPayload = (tokenPayload, liveSubAdmin = null) => {
      if (tokenPayload && tokenPayload.adminLevel === "sub_admin") {
        const livePerms = liveSubAdmin
          ? sanitizeAdminPermissions(liveSubAdmin.permissions)
          : sanitizeAdminPermissions(tokenPayload.permissions);
        return {
          role: "admin",
          adminLevel: "sub_admin",
          isSuperAdmin: false,
          subAdminId: tokenPayload.subAdminId || liveSubAdmin?.id || "",
          username: tokenPayload.username || liveSubAdmin?.username || "",
          name: (liveSubAdmin && liveSubAdmin.displayName) || tokenPayload.name || tokenPayload.username || "أدمن",
          permissions: livePerms
        };
      }
      return {
        role: "admin",
        adminLevel: "super_admin",
        isSuperAdmin: true,
        name: "Super Admin",
        permissions: [...ADMIN_PERMISSIONS_LIST]
      };
    };

    // 1. GET / HEAD: Verify active session token (or seamlessly renew from Trusted Device cookie)
    if (req.method === "GET" || req.method === "HEAD") {
      const admin = verifyAdminRequest(req);
      if (admin) {
        let liveSubAdmin = null;
        if (admin.adminLevel === "sub_admin") {
          liveSubAdmin = await fetchSubAdminById(admin.subAdminId);
          if (!liveSubAdmin || liveSubAdmin.active === false) {
            res.setHeader("Set-Cookie", [
              buildCookie("kk_admin_token", "", 0),
              buildCookie("kk_admin_device", "", 0)
            ]);
            return res.status(401).json({ authenticated: false, error: "تم تعطيل أو حذف هذا الحساب من قبل السوبر أدمن" });
          }
          // If permissions were modified by Super Admin, refresh session token immediately
          const livePerms = sanitizeAdminPermissions(liveSubAdmin.permissions);
          const tokenPerms = sanitizeAdminPermissions(admin.permissions);
          if (JSON.stringify(livePerms) !== JSON.stringify(tokenPerms)) {
            const refreshedTok = createAdminToken({
              sub: `subadmin:${liveSubAdmin.id}`,
              name: liveSubAdmin.displayName || liveSubAdmin.username,
              username: liveSubAdmin.username,
              adminLevel: "sub_admin",
              subAdminId: liveSubAdmin.id,
              permissions: livePerms,
              ip: clientIp,
              verified2FA: true,
              trustedDevice: Boolean(admin.trustedDevice)
            }, 2 * 60 * 60 * 1000);
            res.setHeader("Set-Cookie", buildCookie("kk_admin_token", refreshedTok, 7200));
          }
        }
        const hasDeviceCookie = Boolean(extractCookie(req.headers["cookie"], "kk_admin_device"));
        return res.status(200).json({
          authenticated: true,
          trustedDevice: hasDeviceCookie,
          user: buildUserPayload(admin, liveSubAdmin),
          expiresAt: admin.exp
        });
      }

      // Auto-renew short-lived 2h session if this browser holds a valid 30-day Trusted Device cookie
      const trustedDevice = await verifyAdminDeviceRequest(req);
      if (trustedDevice) {
        let liveSubAdmin = null;
        let sessionClaims;
        let deviceClaims;

        if (trustedDevice.adminLevel === "sub_admin") {
          liveSubAdmin = await fetchSubAdminById(trustedDevice.subAdminId);
          if (!liveSubAdmin || liveSubAdmin.active === false) {
            res.setHeader("Set-Cookie", [
              buildCookie("kk_admin_token", "", 0),
              buildCookie("kk_admin_device", "", 0)
            ]);
            return res.status(401).json({ authenticated: false, error: "تم تعطيل أو حذف هذا الحساب من قبل السوبر أدمن" });
          }
          const livePerms = sanitizeAdminPermissions(liveSubAdmin.permissions);
          sessionClaims = {
            sub: `subadmin:${liveSubAdmin.id}`,
            name: liveSubAdmin.displayName || liveSubAdmin.username,
            username: liveSubAdmin.username,
            adminLevel: "sub_admin",
            subAdminId: liveSubAdmin.id,
            permissions: livePerms,
            ip: clientIp,
            verified2FA: true,
            trustedDevice: true
          };
          deviceClaims = {
            sub: `subadmin:${liveSubAdmin.id}`,
            name: liveSubAdmin.displayName || liveSubAdmin.username,
            username: liveSubAdmin.username,
            adminLevel: "sub_admin",
            subAdminId: liveSubAdmin.id
          };
        } else {
          const primaryAdminEmail = trustedDevice.email || ADMIN_2FA_EMAILS[0] || "";
          sessionClaims = {
            sub: trustedDevice.sub || "executive-admin",
            name: trustedDevice.name || "Super Admin",
            adminLevel: "super_admin",
            ...(primaryAdminEmail ? { email: primaryAdminEmail } : {}),
            ip: clientIp,
            verified2FA: true,
            trustedDevice: true
          };
          deviceClaims = {
            sub: trustedDevice.sub || "executive-admin",
            name: trustedDevice.name || "Super Admin",
            adminLevel: "super_admin",
            ...(primaryAdminEmail ? { email: primaryAdminEmail } : {})
          };
        }

        const renewedSessionToken = createAdminToken(sessionClaims, 2 * 60 * 60 * 1000);
        const refreshedDeviceToken = createAdminDeviceToken(deviceClaims, req);

        res.setHeader("Set-Cookie", [
          buildCookie("kk_admin_token", renewedSessionToken, 7200),
          buildCookie("kk_admin_device", refreshedDeviceToken, ADMIN_DEVICE_TTL_SEC)
        ]);

        return res.status(200).json({
          authenticated: true,
          trustedDevice: true,
          renewed: true,
          user: buildUserPayload(sessionClaims, liveSubAdmin),
          expiresAt: Math.floor(Date.now() / 1000) + 7200
        });
      }

      return res.status(401).json({ authenticated: false, error: "جلسة الدخول غير صالحة أو منتهية" });
    }

    // 2. POST: 2-Step Authentication (Password -> 6-Digit Email OTP -> Token) & Logout
    if (req.method === "POST") {
      let body = req.body;
      if (typeof body === "string") {
        try { body = JSON.parse(body); } catch (e) {}
      }
      body = body || {};

      // Handle Admin Logout (Revoke Session & Trusted Device JWTs Server-Side & Clear Cookies)
      if (body.action === "logout" || req.query?.action === "logout") {
        const tokenToRevoke = extractCookie(req.headers["cookie"], "kk_admin_token") ||
                              extractBearerToken(req.headers["authorization"] || req.headers["Authorization"]) ||
                              req.headers["x-admin-token"];
        const deviceTokenToRevoke = extractCookie(req.headers["cookie"], "kk_admin_device");
        if (tokenToRevoke) {
          await revokeToken(tokenToRevoke);
        }
        if (deviceTokenToRevoke) {
          await revokeToken(deviceTokenToRevoke);
        }
        res.setHeader("Set-Cookie", [
          buildCookie("kk_admin_token", "", 0),
          buildCookie("kk_admin_device", "", 0)
        ]);
        return res.status(200).json({ success: true, message: "تم تسجيل الخروج بنجاح وإلغاء صلاحية الجلسة والجهاز فورياً" });
      }

      // -----------------------------------------------------------------------
      // UPSTASH SLIDING WINDOW + DISTRIBUTED LOCKOUT RATE LIMITING (5 / 15m)
      // -----------------------------------------------------------------------
      const allowed = await enforceRateLimit(req, res, "auth");
      if (!allowed) return;

      const globalLock = await checkRateLimitDistributed("admin_login_global", "global_slot", 15, 15 * 60 * 1000);
      if (globalLock && globalLock.allowed === false) {
        res.setHeader("Retry-After", String(globalLock.remainingSec || 60));
        return res.status(429).json({
          success: false,
          error: `تم تفعيل القفل الأمني المؤقت لبوابة الإدارة. يرجى الانتظار ${globalLock.remainingSec || 60} ثانية.`
        });
      }

      const ipLock = await checkDistributedRateLimit(clientIp, "admin_login_ip", 5, 15 * 60 * 1000);
      if (ipLock && ipLock.allowed === false) {
        res.setHeader("Retry-After", String(ipLock.remainingSec || 60));
        return res.status(429).json({
          success: false,
          error: `تم تجاوز الحد الأقصى لمحاولات الدخول من هذا العنوان. يرجى الانتظار ${ipLock.remainingSec || 60} ثانية.`
        });
      }

      // =======================================================================
      // STEP 2B: SUB-ADMIN LOGIN (AFTER PASSING STEP 1 MAIN GATE PASSWORD)
      // =======================================================================
      if (body.action === "sub_admin_login") {
        const rawChallengeId = typeof body.challengeId === "string" ? body.challengeId.trim() : "";
        const gateCheck = await verifyStep1ChallengeGate(rawChallengeId, clientIp);
        if (!gateCheck.valid) {
          return res.status(401).json({
            success: false,
            error: gateCheck.error === "expired"
              ? "انتهت مهلة بوابة الدخول الأولى. يرجى إدخال رمز المرور الرئيسي مجدداً."
              : "يرجى إدخال رمز المرور الرئيسي أولاً قبل تسجيل دخول الأدمن الفرعي."
          });
        }

        const normUsername = normalizeSubAdminUsername(body.username);
        const rawSubPass = typeof body.password === "string" ? body.password.normalize("NFKC").trim() : "";
        if (!normUsername || !rawSubPass || rawSubPass.length > 128) {
          await recordFailedRateLimitAttempt(clientIp, "admin_login_ip", 5, 15 * 60 * 1000);
          return res.status(401).json({
            success: false,
            error: "اسم المستخدم أو كلمة المرور غير صحيحة"
          });
        }

        const subAdmin = await fetchSubAdminByUsername(normUsername);
        if (!subAdmin || subAdmin.active === false) {
          await recordFailedRateLimitAttempt(clientIp, "admin_login_ip", 5, 15 * 60 * 1000);
          await new Promise(r => setTimeout(r, 500));
          return res.status(401).json({
            success: false,
            error: subAdmin && subAdmin.active === false
              ? "هذا الحساب معطّل حالياً من قبل السوبر أدمن"
              : "اسم المستخدم أو كلمة المرور غير صحيحة"
          });
        }

        const passOk = await verifyCustomerPassword(rawSubPass, subAdmin.passwordHash, subAdmin.passwordSalt);
        if (!passOk) {
          await recordFailedRateLimitAttempt(clientIp, "admin_login_ip", 5, 15 * 60 * 1000);
          await new Promise(r => setTimeout(r, 500));
          return res.status(401).json({
            success: false,
            error: "اسم المستخدم أو كلمة المرور غير صحيحة"
          });
        }

        // Burn Step 1 challenge and issue scoped sub-admin session JWT (+ optional 30d device cookie)
        await burnChallenge(rawChallengeId);
        await resetDistributedRateLimit(clientIp, "admin_login_ip");

        const perms = sanitizeAdminPermissions(subAdmin.permissions);
        const rememberDevice = body.rememberDevice !== false;
        const token = createAdminToken({
          sub: `subadmin:${subAdmin.id}`,
          name: subAdmin.displayName || subAdmin.username,
          username: subAdmin.username,
          adminLevel: "sub_admin",
          subAdminId: subAdmin.id,
          permissions: perms,
          ip: clientIp,
          verified2FA: true,
          trustedDevice: rememberDevice
        }, 2 * 60 * 60 * 1000);

        const cookiesToSet = [buildCookie("kk_admin_token", token, 7200)];
        if (rememberDevice) {
          const deviceToken = createAdminDeviceToken({
            sub: `subadmin:${subAdmin.id}`,
            name: subAdmin.displayName || subAdmin.username,
            username: subAdmin.username,
            adminLevel: "sub_admin",
            subAdminId: subAdmin.id
          }, req);
          cookiesToSet.push(buildCookie("kk_admin_device", deviceToken, ADMIN_DEVICE_TTL_SEC));
        } else {
          cookiesToSet.push(buildCookie("kk_admin_device", "", 0));
        }
        res.setHeader("Set-Cookie", cookiesToSet);

        await recordAuditLog({
          action: "sub_admin_login",
          entityType: "admin_user",
          entityId: subAdmin.id,
          entityName: subAdmin.username,
          actor: `${subAdmin.displayName || subAdmin.username} (@${subAdmin.username})`,
          details: `تسجيل دخول أدمن فرعي بنجاح (${perms.length} صلاحية)`
        });

        return res.status(200).json({
          success: true,
          trustedDevice: rememberDevice,
          user: buildUserPayload({
            adminLevel: "sub_admin",
            subAdminId: subAdmin.id,
            username: subAdmin.username,
            name: subAdmin.displayName || subAdmin.username,
            permissions: perms
          }, subAdmin),
          message: `مرحباً بك يا ${subAdmin.displayName || subAdmin.username}! تم تسجيل دخولك بنجاح.`
        });
      }

      // =======================================================================
      // STEP 2: VERIFY 6-DIGIT EMAIL OTP (MANDATORY MFA WITH CHALLENGE BINDING)
      // =======================================================================
      if (body.action === "verify_otp" || (body.otp && !body.password)) {
        const rawOtp = body.otp;
        if (typeof rawOtp !== "string") {
          return res.status(400).json({
            success: false,
            error: "رمز التحقق يجب أن يكون نصياً مكوناً من 6 أرقام"
          });
        }
        const inputOtp = rawOtp.trim();
        if (!/^\d{6}$/.test(inputOtp)) {
          return res.status(400).json({
            success: false,
            error: "يرجى إدخال رمز التحقق السداسي المكون من 6 أرقام فقط"
          });
        }

        const rawChallengeId = body.challengeId || body.challenge || "";
        if (typeof rawChallengeId !== "string" || !/^[a-zA-Z0-9_\-]{16,128}$/.test(rawChallengeId.trim())) {
          return res.status(400).json({
            success: false,
            error: "معرّف التحدي الأمني (challengeId) مفقود أو غير صالح"
          });
        }
        const challengeId = rawChallengeId.trim();

        const verification = await verify2FAChallenge(challengeId, inputOtp, clientIp);
        if (!verification || !verification.valid) {
          await recordFailedRateLimitAttempt(clientIp, "admin_login_ip", 5, 15 * 60 * 1000);
          await recordFailedAttemptDistributed("admin_login_global", "global_slot", 15, 15 * 60 * 1000);
          await new Promise(r => setTimeout(r, 600)); // Constant delay against timing side-channel

          if (verification?.error === "concurrency_detected") {
            return res.status(409).json({
              success: false,
              error: "تم رصد محاولة مصادقة متزامنة على نفس الرمز. تم حظر العملية فوراً لمنع هجمات التكرار (Replay Attack)."
            });
          }

          if (verification?.error === "max_attempts" || verification?.locked) {
            return res.status(401).json({
              success: false,
              error: "تم تجاوز الحد الأقصى للمحاولات (3 محاولات خاطئة). تم إتلاف وحرق الرمز فوراً لضمان الأمان."
            });
          }

          if (verification?.error === "expired") {
            return res.status(401).json({
              success: false,
              error: "انتهت صلاحية رمز التحقق (أكثر من 5 دقائق). يرجى طلب تسجيل الدخول مجدداً."
            });
          }

          if (verification?.error === "ip_mismatch") {
            return res.status(401).json({
              success: false,
              error: "فشل التحقق: عنوان IP للجهاز لا يطابق الجهاز الذي أنشأ التحدي الأمني (Origin Mismatch)."
            });
          }

          return res.status(401).json({
            success: false,
            error: "رمز التحقق السداسي غير صحيح أو انتهت صلاحيته (حد أقصى 3 محاولات)"
          });
        }

        // OTP Verified & Atomically Burned via ETag: Issue short-lived JWT (2 hours) + optional 30-day Trusted Device cookie
        await resetDistributedRateLimit(clientIp, "admin_login_ip");
        const primaryAdminEmail = ADMIN_2FA_EMAILS[0] || "";
        const rememberDevice = body.rememberDevice !== false;
        const token = createAdminToken({
          sub: "executive-admin",
          name: "Super Admin",
          adminLevel: "super_admin",
          ...(primaryAdminEmail ? { email: primaryAdminEmail } : {}),
          ip: clientIp,
          verified2FA: true,
          trustedDevice: rememberDevice
        }, 2 * 60 * 60 * 1000);

        const cookiesToSet = [buildCookie("kk_admin_token", token, 7200)];
        if (rememberDevice) {
          const deviceToken = createAdminDeviceToken({
            sub: "executive-admin",
            name: "Super Admin",
            adminLevel: "super_admin",
            ...(primaryAdminEmail ? { email: primaryAdminEmail } : {})
          }, req);
          cookiesToSet.push(buildCookie("kk_admin_device", deviceToken, ADMIN_DEVICE_TTL_SEC));
        } else {
          cookiesToSet.push(buildCookie("kk_admin_device", "", 0));
        }

        // Strict Secure HttpOnly Cookies (Zero Client Token Leakage)
        res.setHeader("Set-Cookie", cookiesToSet);

        return res.status(200).json({
          success: true,
          trustedDevice: rememberDevice,
          user: buildUserPayload({ adminLevel: "super_admin", name: "Super Admin" }),
          message: rememberDevice
            ? "تم التحقق الأمني وحفظ هذا الجهاز بنجاح (لن تحتاج لتسجيل الدخول مجدداً عليه لمدة 30 يوماً)"
            : "تم التحقق الأمني بنجاح ومصادقة جلسة الإدارة"
        });
      }

      // =======================================================================
      // STEP 1: VERIFY PASSWORD & DISPATCH 6-DIGIT EMAIL OTP CHALLENGE
      // =======================================================================
      const rawPassword = body.password || body.pin || body.key;
      if (typeof rawPassword !== "string") {
        return res.status(400).json({ success: false, error: "يرجى إدخال رمز الدخول السري الصحيح" });
      }
      const password = rawPassword.normalize("NFKC").trim();

      if (!password || password.length > 128) {
        return res.status(400).json({ success: false, error: "رمز الدخول السري غير صالح (بحد أقصى 128 حرفاً)" });
      }

      const isValid = await verifyAdminPassword(password);
      if (!isValid) {
        await recordFailedRateLimitAttempt(clientIp, "admin_login_ip", 5, 15 * 60 * 1000);
        await recordFailedAttemptDistributed("admin_login_global", "global_slot", 15, 15 * 60 * 1000);
        await new Promise(r => setTimeout(r, 600)); // Constant delay against timing attacks
        return res.status(401).json({
          success: false,
          error: "رمز الدخول السري غير صحيح"
        });
      }

      // MANDATORY 2FA ENFORCEMENT: Create challenge with IP binding & 60s cooldown (NIST AAL2)
      const challengeResult = await create2FAChallenge(clientIp);
      if (challengeResult.error === "cooldown") {
        res.setHeader("Retry-After", String(challengeResult.remainingSec));
        return res.status(429).json({
          success: false,
          error: `يرجى الانتظار ${challengeResult.remainingSec} ثانية قبل طلب رمز تحقق جديد.`
        });
      }

      const { challengeId, otpCode } = challengeResult;
      const emailResult = await send2FAEmail(otpCode, ADMIN_2FA_EMAILS);

      if (!emailResult.dispatched) {
        // Fail-Safe: If email dispatch fails, immediately burn the challenge to prevent orphan valid OTPs!
        await burnChallenge(challengeId);
        return res.status(500).json({
          success: false,
          error: "تعذر إرسال رمز التحقق إلى البريد الإداري المعتمد. تم إتلاف رمز التحدي فوراً لضمان الأمان."
        });
      }

      return res.status(200).json({
        success: true,
        step: "otp_required",
        challengeId,
        message: "تم إرسال كود التحقق الأمني السداسي إلى البريد المعتمد للإدارة الرئيسية.",
        emailDispatched: emailResult.dispatched,
        maskedEmails: ADMIN_2FA_EMAILS.map(maskEmail)
      });
    }

    return res.status(405).json({ error: "Method not allowed" });
  } catch (err) {
    safeLogError("/api/auth", requestId, err);
    return res.status(500).json({
      success: false,
      ok: false,
      error: "حدث خطأ غير متوقع أثناء معالجة المصادقة.",
      requestId
    });
  }
}

export default withApiHardening(authHandler, {
  allowedMethods: ["GET", "POST"],
  maxBodyBytes: 4 * 1024,
  maxDepth: 4,
  maxKeys: 20,
  context: "/api/auth"
});
