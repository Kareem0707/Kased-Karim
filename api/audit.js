// Vercel Serverless Function: /api/audit
// Privileged Admin Audit Trail & Soft-Deleted Records Inspector (OWASP ASVS Level 3)
// Provides full visibility into admin user activity (creates, updates, blocked deletes, soft deletes, restores)
// and soft-deleted entities (deleted_at, deleted_by) across products, categories, orders, and reviews.

import {
  verifyAdminRequest,
  hasAdminPermission,
  firebaseFetch,
  buildSafeRtdbPath,
  setSecurityHeaders,
  withApiHardening,
  safeLogError
} from "./_auth.js";
import { enforceRateLimit } from "../lib/rateLimit.js";

export const dynamic = "force-dynamic";
export const revalidate = 0;

async function fetchCollectionArray(collection) {
  try {
    const res = await firebaseFetch(buildSafeRtdbPath(collection), {
      method: "GET",
      cache: "no-store",
      timeoutMs: 4000
    });
    if (!res.ok) return [];
    const raw = await res.json();
    if (!raw || typeof raw !== "object") return [];
    return Array.isArray(raw) ? raw.filter(Boolean) : Object.values(raw).filter(Boolean);
  } catch (e) {
    return [];
  }
}

async function auditHandler(req, res, { requestId } = {}) {
  if (setSecurityHeaders(req, res, { cacheControl: "no-store, no-cache, must-revalidate, private" })) return;

  if (req.method !== "GET" && req.method !== "HEAD") {
    res.setHeader("Allow", "GET, HEAD, OPTIONS");
    return res.status(405).json({ success: false, error: "طريقة الطلب غير مسموح بها (Method Not Allowed)." });
  }

  const allowed = await enforceRateLimit(req, res, "read");
  if (!allowed) return;

  // Strict Admin-Only Gate (OWASP API5: BFLA)
  const admin = verifyAdminRequest(req);
  if (!admin) {
    return res.status(401).json({
      success: false,
      error: "غير مصرح بالوصول. استعراض سجل التدقيق والمحذوفات اللطيفة مقصور على الإدارة العليا."
    });
  }
  if (!hasAdminPermission(admin, "audit")) {
    return res.status(403).json({
      success: false,
      code: "PERMISSION_DENIED",
      error: "ليس لديك صلاحية الاطلاع على سجل التدقيق والنشاطات الإدارية."
    });
  }

  try {
    const includeDeleted = req.query?.include_deleted === "1" || req.query?.include_deleted === "true";
    const actionFilter = typeof req.query?.action === "string" ? req.query.action.trim().slice(0, 64) : "";
    const entityFilter = typeof req.query?.entity === "string" ? req.query.entity.trim().slice(0, 40) : "";
    const rawLimit = parseInt(req.query?.limit || "100", 10);
    const limit = Number.isInteger(rawLimit) && rawLimit >= 1 ? Math.min(rawLimit, 200) : 100;

    // Fetch audit logs (and optionally soft-deleted items in parallel)
    const tasks = [fetchCollectionArray("audit_logs")];
    if (includeDeleted) {
      tasks.push(
        fetchCollectionArray("products"),
        fetchCollectionArray("categories"),
        fetchCollectionArray("orders"),
        fetchCollectionArray("reviews")
      );
    }

    const results = await Promise.all(tasks);
    let logs = results[0] || [];

    if (actionFilter) {
      logs = logs.filter(l => l && l.action === actionFilter);
    }
    if (entityFilter) {
      logs = logs.filter(l => l && l.entityType === entityFilter);
    }

    logs.sort((a, b) => (Number(b.timestamp) || 0) - (Number(a.timestamp) || 0));
    const slicedLogs = logs.slice(0, limit);

    const payload = {
      success: true,
      count: slicedLogs.length,
      total: logs.length,
      logs: slicedLogs
    };

    if (includeDeleted) {
      const products = (results[1] || [])
        .filter(p => p && (p.deleted_at || p.deleted === true))
        .map(p => ({
          entityType: "product",
          id: p.id,
          name: p.name || p.id,
          deleted_at: p.deleted_at || null,
          deleted_by: p.deleted_by || "غير مسجل",
          extra: p.price !== undefined ? `${p.price} ج.م` : ""
        }));

      const categories = (results[2] || [])
        .filter(c => c && (c.deleted_at || c.deleted === true))
        .map(c => ({
          entityType: "category",
          id: c.id,
          name: c.name || c.id,
          deleted_at: c.deleted_at || null,
          deleted_by: c.deleted_by || "غير مسجل",
          extra: c.parentId ? `قسم فرعي (${c.parentId})` : "قسم رئيسي"
        }));

      const orders = (results[3] || [])
        .filter(o => o && (o.deleted_at || o.deleted === true))
        .map(o => ({
          entityType: "order",
          id: o.id,
          name: `طلب #${o.orderNumber || o.id} (${o.customer?.name || "عميل"})`,
          deleted_at: o.deleted_at || null,
          deleted_by: o.deleted_by || "غير مسجل",
          extra: `${o.total || 0} ج.م • ${o.status || ""}`
        }));

      const reviews = (results[4] || [])
        .filter(r => r && (r.deleted_at || r.deleted === true))
        .map(r => ({
          entityType: "review",
          id: r.id,
          name: `تقييم ${r.author || "عميل"} (${r.productName || r.productId || ""})`,
          deleted_at: r.deleted_at || null,
          deleted_by: r.deleted_by || "غير مسجل",
          extra: `${r.rating || 5} ★`
        }));

      const softDeleted = [...products, ...categories, ...orders, ...reviews]
        .sort((a, b) => new Date(b.deleted_at || 0).getTime() - new Date(a.deleted_at || 0).getTime());

      payload.softDeleted = softDeleted;
      payload.softDeletedCounts = {
        products: products.length,
        categories: categories.length,
        orders: orders.length,
        reviews: reviews.length,
        total: softDeleted.length
      };
    }

    return res.status(200).json(payload);
  } catch (err) {
    safeLogError("/api/audit", requestId, err);
    return res.status(500).json({
      success: false,
      error: "تعذر تحميل سجل التدقيق والمحذوفات اللطيفة.",
      requestId
    });
  }
}

export default withApiHardening(auditHandler, {
  allowedMethods: ["GET", "HEAD"],
  maxBodyBytes: 4096,
  requireJsonBody: false,
  context: "/api/audit"
});
