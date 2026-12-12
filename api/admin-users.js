// Vercel Serverless Function: /api/admin-users
// Super Admin Exclusive Sub-Admin Accounts & Granular Permissions (RBAC) Management
// Strictly Protected: ONLY Super Admin (adminLevel !== "sub_admin") can access any method

import crypto from "crypto";
import {
  verifyAdminRequest,
  isSuperAdmin,
  getAdminActor,
  recordAuditLog,
  sanitizeAdminPermissions,
  normalizeSubAdminUsername,
  fetchAllSubAdmins,
  fetchSubAdminById,
  hashCustomerPassword,
  sanitizePathId,
  firebaseFetch,
  buildSafeRtdbPath,
  assertSafeRtdbPayload,
  setSecurityHeaders,
  withApiHardening,
  safeLogError
} from "./_auth.js";
import { enforceRateLimit } from "../lib/rateLimit.js";

export const dynamic = "force-dynamic";
export const revalidate = 0;

function sanitizeSubAdminForClient(u) {
  if (!u || typeof u !== "object") return null;
  return {
    id: String(u.id || ""),
    username: String(u.username || ""),
    displayName: String(u.displayName || u.username || ""),
    permissions: sanitizeAdminPermissions(u.permissions),
    active: u.active !== false,
    createdAt: u.createdAt || null,
    updatedAt: u.updatedAt || null,
    createdBy: u.createdBy || "Super Admin"
  };
}

async function adminUsersHandler(req, res, { requestId } = {}) {
  if (setSecurityHeaders(req, res, { cacheControl: "no-store, no-cache, must-revalidate, private" })) return;

  const allowed = await enforceRateLimit(req, res, req.method === "GET" ? "read" : "write");
  if (!allowed) return;

  // Strict Super-Admin-Only Gate (OWASP API5: BFLA)
  const admin = verifyAdminRequest(req);
  if (!admin) {
    return res.status(401).json({
      success: false,
      error: "غير مصرح بالوصول. يلزم تسجيل الدخول كسوبر أدمن."
    });
  }
  if (!isSuperAdmin(admin)) {
    return res.status(403).json({
      success: false,
      code: "SUPER_ADMIN_ONLY",
      error: "إدارة حسابات الأدمن والصلاحيات مقصورة على السوبر أدمن فقط."
    });
  }

  const actor = getAdminActor(admin);

  try {
    // 1. GET: List all sub-admin accounts (zero password hash leakage)
    if (req.method === "GET" || req.method === "HEAD") {
      const all = await fetchAllSubAdmins();
      const sanitized = all
        .map(sanitizeSubAdminForClient)
        .filter(Boolean)
        .sort((a, b) => (Number(b.createdAt) || 0) - (Number(a.createdAt) || 0));

      return res.status(200).json({
        success: true,
        count: sanitized.length,
        admins: sanitized
      });
    }

    // Parse JSON body for mutations
    let body = req.body;
    if (typeof body === "string") {
      try { body = JSON.parse(body); } catch (e) { body = {}; }
    }
    body = body && typeof body === "object" ? body : {};

    // 2. POST: Create a new sub-admin account
    if (req.method === "POST") {
      const username = normalizeSubAdminUsername(body.username);
      if (!username) {
        return res.status(400).json({
          success: false,
          error: "اسم المستخدم غير صالح (يجب أن يكون 3 إلى 32 حرفاً إنجليزياً أو أرقاماً أو . _ - فقط)"
        });
      }

      const displayName = String(body.displayName || username)
        .replace(/[<>]/g, "")
        .trim()
        .slice(0, 80);

      const rawPassword = typeof body.password === "string" ? body.password.normalize("NFKC").trim() : "";
      if (rawPassword.length < 6 || rawPassword.length > 128) {
        return res.status(400).json({
          success: false,
          error: "كلمة المرور يجب أن تتراوح بين 6 و 128 حرفاً"
        });
      }

      const permissions = sanitizeAdminPermissions(body.permissions);
      if (permissions.length === 0) {
        return res.status(400).json({
          success: false,
          error: "يرجى اختيار صلاحية واحدة على الأقل لهذا الحساب"
        });
      }

      // Prevent duplicate usernames
      const existing = await fetchAllSubAdmins();
      if (existing.some(u => u && String(u.username || "").toLowerCase() === username)) {
        return res.status(409).json({
          success: false,
          error: `اسم المستخدم "${username}" مسجل بالفعل. يرجى اختيار اسم آخر.`
        });
      }

      const hashed = await hashCustomerPassword(rawPassword);
      if (!hashed || !hashed.hash || !hashed.salt) {
        return res.status(500).json({ success: false, error: "تعذر تشفير كلمة المرور" });
      }

      const now = Date.now();
      const newId = `ADM-${now.toString(36).toUpperCase()}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
      const record = {
        id: newId,
        username,
        displayName: displayName || username,
        passwordHash: hashed.hash,
        passwordSalt: hashed.salt,
        permissions,
        active: body.active !== false,
        createdAt: now,
        updatedAt: now,
        createdBy: actor
      };

      assertSafeRtdbPayload(record);

      const saveRes = await firebaseFetch(buildSafeRtdbPath("admin_users", newId), {
        method: "PUT",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(record)
      });

      if (!saveRes.ok) {
        return res.status(502).json({ success: false, error: "تعذر حفظ حساب الأدمن على قاعدة البيانات" });
      }

      await recordAuditLog({
        action: "sub_admin_created",
        entityType: "admin_user",
        entityId: newId,
        entityName: username,
        actor,
        details: `إنشاء حساب أدمن فرعي (@${username}) بصلاحيات: ${permissions.join(", ")}`
      });

      return res.status(201).json({
        success: true,
        admin: sanitizeSubAdminForClient(record),
        message: `تم إنشاء حساب الأدمن "${displayName || username}" بنجاح`
      });
    }

    // 3. PATCH: Update sub-admin permissions, displayName, active status, or password
    if (req.method === "PATCH") {
      const safeId = sanitizePathId(body.id || req.query?.id);
      if (!safeId) {
        return res.status(400).json({ success: false, error: "معرف حساب الأدمن مطلوب وصالح" });
      }

      const existing = await fetchSubAdminById(safeId);
      if (!existing) {
        return res.status(404).json({ success: false, error: "حساب الأدمن غير موجود" });
      }

      const patchData = { updatedAt: Date.now() };

      if (body.displayName !== undefined) {
        const cleanName = String(body.displayName).replace(/[<>]/g, "").trim().slice(0, 80);
        if (cleanName) patchData.displayName = cleanName;
      }

      if (body.permissions !== undefined) {
        const cleanPerms = sanitizeAdminPermissions(body.permissions);
        if (cleanPerms.length === 0) {
          return res.status(400).json({ success: false, error: "يجب الإبقاء على صلاحية واحدة على الأقل أو تعطيل الحساب" });
        }
        patchData.permissions = cleanPerms;
      }

      if (body.active !== undefined) {
        patchData.active = Boolean(body.active);
      }

      if (typeof body.password === "string" && body.password.trim().length > 0) {
        const rawPassword = body.password.normalize("NFKC").trim();
        if (rawPassword.length < 6 || rawPassword.length > 128) {
          return res.status(400).json({ success: false, error: "كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل" });
        }
        const hashed = await hashCustomerPassword(rawPassword);
        if (!hashed) return res.status(500).json({ success: false, error: "تعذر تشفير كلمة المرور الجديدة" });
        patchData.passwordHash = hashed.hash;
        patchData.passwordSalt = hashed.salt;
      }

      assertSafeRtdbPayload(patchData);

      const patchRes = await firebaseFetch(buildSafeRtdbPath("admin_users", safeId), {
        method: "PATCH",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patchData)
      });

      if (!patchRes.ok) {
        return res.status(502).json({ success: false, error: "تعذر تحديث بيانات حساب الأدمن" });
      }

      const updated = { ...existing, ...patchData };
      await recordAuditLog({
        action: "sub_admin_updated",
        entityType: "admin_user",
        entityId: safeId,
        entityName: existing.username,
        actor,
        details: `تحديث حساب الأدمن (@${existing.username})${patchData.permissions ? ` • الصلاحيات: ${patchData.permissions.join(", ")}` : ""}${patchData.active !== undefined ? ` • الحالة: ${patchData.active ? "مفعّل" : "معطّل"}` : ""}${patchData.passwordHash ? " • تم تغيير كلمة المرور" : ""}`
      });

      return res.status(200).json({
        success: true,
        admin: sanitizeSubAdminForClient(updated),
        message: "تم تحديث بيانات وصلاحيات الأدمن بنجاح"
      });
    }

    // 4. DELETE: Remove sub-admin account permanently
    if (req.method === "DELETE") {
      const safeId = sanitizePathId(req.query?.id || body.id);
      if (!safeId) {
        return res.status(400).json({ success: false, error: "معرف حساب الأدمن مطلوب" });
      }

      const existing = await fetchSubAdminById(safeId);
      if (!existing) {
        return res.status(404).json({ success: false, error: "حساب الأدمن غير موجود" });
      }

      const delRes = await firebaseFetch(buildSafeRtdbPath("admin_users", safeId), {
        method: "DELETE",
        cache: "no-store"
      });

      if (!delRes.ok) {
        return res.status(502).json({ success: false, error: "تعذر حذف حساب الأدمن" });
      }

      await recordAuditLog({
        action: "sub_admin_deleted",
        entityType: "admin_user",
        entityId: safeId,
        entityName: existing.username,
        actor,
        details: `حذف حساب الأدمن الفرعي (@${existing.username})`
      });

      return res.status(200).json({
        success: true,
        deletedId: safeId,
        message: `تم حذف حساب الأدمن "@${existing.username}" بنجاح`
      });
    }

    res.setHeader("Allow", "GET, POST, PATCH, DELETE, OPTIONS");
    return res.status(405).json({ success: false, error: "طريقة الطلب غير مسموح بها" });
  } catch (err) {
    safeLogError("/api/admin-users", requestId, err);
    return res.status(500).json({
      success: false,
      error: "حدث خطأ غير متوقع أثناء إدارة حسابات الأدمن",
      requestId
    });
  }
}

export default withApiHardening(adminUsersHandler, {
  allowedMethods: ["GET", "POST", "PATCH", "DELETE"],
  maxBodyBytes: 32 * 1024,
  maxDepth: 4,
  maxKeys: 60,
  context: "/api/admin-users"
});
