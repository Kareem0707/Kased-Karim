// Vercel Serverless Function: /api/settings
// Handles Cloud Persistence for Categories, Showroom Settings & Contact Links
// Strictly Separates Public Storefront Read from Privileged Admin Mutation (OWASP API5: BFLA & ASVS Level 3)

import {
  verifyAdminRequest,
  getAdminActor,
  recordAuditLog,
  sanitizePathId,
  firebaseFetch,
  buildSafeRtdbPath,
  assertSafeRtdbPayload,
  sanitizePublicSettings,
  sanitizeLightingGuide,
  sanitizeFaqSection,
  redactSecretUrl,
  setSecurityHeaders,
  withApiHardening,
  safeLogError
} from "./_auth.js";
import { enforceRateLimit } from "../lib/rateLimit.js";

export const dynamic = "force-dynamic";
export const revalidate = 0;

async function bumpSyncMetadata(actionType = "settings_update") {
  try {
    const now = Date.now();
    await firebaseFetch(buildSafeRtdbPath("sync_meta"), {
      method: "PUT",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        version: now,
        timestamp: now,
        action: actionType
      })
    });
  } catch (e) {}
}

async function settingsHandler(req, res, { requestId, safeBody } = {}) {
  // 1. Mandatory CORS & Security Headers Gate (Axis 7: ASVS 14.4 & 14.5)
  if (setSecurityHeaders(req, res, { cacheControl: "no-store, no-cache, must-revalidate, private" })) return;

  const type = req.query?.type;

  try {
    // 2. Payload Size Limit Guard (DoS Mitigation - CWE-400 / OWASP API4)
    const MAX_SETTINGS_PAYLOAD = 128 * 1024; // 128 KB
    const contentLength = parseInt(req.headers["content-length"] || "0", 10);
    if (contentLength > MAX_SETTINGS_PAYLOAD) {
      return res.status(413).json({
        success: false,
        error: "حجم الطلب يتجاوز الحد الأقصى المسموح به (128 كيلوبايت)."
      });
    }

    // -------------------------------------------------------------------------
    // 1. GET / HEAD: Fetch Categories and/or Showroom Settings
    // -------------------------------------------------------------------------
    if (req.method === "GET" || req.method === "HEAD") {
      // Sliding Window Rate Limiting for Public Storefront Settings (60 requests per minute)
      const allowed = await enforceRateLimit(req, res, "read");
      if (!allowed) return;

      const t = Date.now();
      const admin = verifyAdminRequest(req);
      const shouldIncludeDeleted = Boolean(admin) && (
        req.query?.include_deleted === "1" ||
        req.query?.include_deleted === "true" ||
        req.query?.includeDeleted === "1" ||
        req.query?.includeDeleted === "true"
      );
      let categories = null;
      let settings = null;

      if (!type || type === "categories") {
        try {
          const catRes = await firebaseFetch(buildSafeRtdbPath("categories"), { cache: "no-store" }, { t });
          if (catRes.ok) {
            const raw = await catRes.json();
            let list = [];
            if (Array.isArray(raw)) {
              list = raw.filter(Boolean);
            } else if (raw && typeof raw === "object") {
              list = Object.values(raw).filter(Boolean);
            }
            categories = shouldIncludeDeleted
              ? list
              : list.filter(c => c && !c.deleted_at && c.deleted !== true);
          }
        } catch (e) {}
      }

      if (!type || type === "settings") {
        try {
          const setRes = await firebaseFetch(buildSafeRtdbPath("settings"), { cache: "no-store" }, { t });
          if (setRes.ok) {
            settings = await setRes.json();
          }
        } catch (e) {}
      }

      // If requested by an authenticated Admin: return full settings
      if (admin) {
        return res.status(200).json({
          success: true,
          isAdmin: true,
          categories: categories || undefined,
          settings: settings || undefined
        });
      }

      // PUBLIC STOREFRONT READ (Axis 3: Strict Zero-Leakage Allowlist DTO)
      const publicCategories = categories
        ? categories
            .filter(c => c && !c.deleted_at && c.deleted !== true && c.active !== false)
            .map((c, idx) => ({
              id: String(c.id || "cat_" + idx).replace(/[^a-zA-Z0-9_\-]/g, "").slice(0, 50),
              name: String(c.name || "").trim().replace(/[<>]/g, "").slice(0, 100),
              nameEn: String(c.nameEn || c.enName || "").trim().replace(/[<>]/g, "").slice(0, 100),
              parentId: c.parentId ? String(c.parentId).replace(/[^a-zA-Z0-9_\-]/g, "").slice(0, 50) : null,
              icon: String(c.icon || "fa-gem").trim().replace(/[<>]/g, "").slice(0, 50),
              count: parseInt(c.count, 10) || 0
            })).filter(c => c.name)
        : undefined;

      const publicSettings = settings
        ? sanitizePublicSettings(settings)
        : sanitizePublicSettings({});

      return res.status(200).json({
        success: true,
        categories: publicCategories,
        settings: publicSettings
      });
    }

    // -------------------------------------------------------------------------
    // 2. POST / PUT / PATCH: Update Categories or Settings (ADMIN ONLY) (Axis 1: BFLA)
    // -------------------------------------------------------------------------
    if (req.method === "POST" || req.method === "PUT" || req.method === "PATCH") {
      const admin = verifyAdminRequest(req);
      if (!admin) {
        return res.status(401).json({
          success: false,
          error: "غير مصرح بالوصول. يلزم صلاحيات الإدارة لتعديل إعدادات المعرض."
        });
      }
      const actor = getAdminActor(admin);

      let body = req.body;
      if (typeof body === "string") {
        try {
          body = JSON.parse(body);
        } catch (e) {
          return res.status(400).json({ success: false, error: "حزمة البيانات المرسلة غير صالحة (Invalid JSON)." });
        }
      }
      body = body || {};

      // SUB-CASE A0: RESTORE A SOFT-DELETED CATEGORY
      if ((body.type === "categories" || type === "categories") && (body.action === "restore" || req.query?.action === "restore")) {
        const safeCatId = sanitizePathId(String(body.id || req.query?.id || ""));
        if (!safeCatId) {
          return res.status(400).json({ success: false, error: "معرف القسم مطلوب للاسترجاع." });
        }
        const existingRes = await firebaseFetch(buildSafeRtdbPath("categories"), { cache: "no-store" });
        if (!existingRes.ok) {
          return res.status(502).json({ success: false, error: "تعذر قراءة قائمة الأقسام من السحابة." });
        }
        const rawCats = await existingRes.json();
        const catList = Array.isArray(rawCats)
          ? rawCats.filter(Boolean)
          : (rawCats && typeof rawCats === "object" ? Object.values(rawCats).filter(Boolean) : []);

        const targetIdx = catList.findIndex(c => c && String(c.id) === safeCatId);
        if (targetIdx === -1) {
          return res.status(404).json({ success: false, error: "القسم المطلوب استرجاعه غير موجود." });
        }

        const nowIso = new Date().toISOString();
        const restoredCat = { ...catList[targetIdx], active: true, restored_at: nowIso, restored_by: actor, updatedAt: Date.now() };
        delete restoredCat.deleted_at;
        delete restoredCat.deleted_by;
        delete restoredCat.deleted;
        catList[targetIdx] = restoredCat;

        assertSafeRtdbPayload(catList);
        const saveRes = await firebaseFetch(buildSafeRtdbPath("categories"), {
          method: "PUT",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(catList)
        });
        if (!saveRes.ok) {
          return res.status(502).json({ success: false, error: "تعذر حفظ استرجاع القسم على السحابة." });
        }

        await bumpSyncMetadata("category_restore");
        await recordAuditLog({
          action: "category_restored",
          entityType: "category",
          entityId: safeCatId,
          entityName: restoredCat.name || safeCatId,
          actor,
          details: `استرجاع القسم المحذوف لطيفاً "${restoredCat.name || safeCatId}"`
        });

        return res.status(200).json({
          success: true,
          restored: true,
          id: safeCatId,
          category: restoredCat,
          message: "تم استرجاع القسم المحذوف لطيفاً بنجاح."
        });
      }

      // SUB-CASE A: CATEGORIES UPDATE (Preserves existing soft-deleted categories in RTDB)
      if (body.type === "categories" || Array.isArray(body.categories)) {
        const rawCats = Array.isArray(body.categories) ? body.categories : (Array.isArray(body) ? body : []);
        const cleanCats = rawCats.map((c, idx) => {
          const item = {
            id: String(c.id || "cat_" + idx).replace(/[^a-zA-Z0-9_\-]/g, "").slice(0, 50),
            name: String(c.name || "").trim().replace(/[<>]/g, "").slice(0, 100),
            nameEn: String(c.nameEn || c.enName || "").trim().replace(/[<>]/g, "").slice(0, 100),
            icon: String(c.icon || "fa-gem").trim().replace(/[<>]/g, "").slice(0, 50),
            count: parseInt(c.count, 10) || 0,
            active: c.active !== false
          };
          if (c.parentId) {
            item.parentId = String(c.parentId).replace(/[^a-zA-Z0-9_\-]/g, "").slice(0, 50);
          }
          if (c.deleted_at) {
            item.deleted_at = String(c.deleted_at).slice(0, 60);
            item.active = false;
          }
          if (c.deleted_by) {
            item.deleted_by = String(c.deleted_by).replace(/[<>]/g, "").trim().slice(0, 120);
          }
          return item;
        }).filter(c => c.name);

        // Preserve any existing soft-deleted categories in RTDB so updates never wipe soft-delete archive
        const mergedCats = [...cleanCats];
        const incomingIds = new Set(cleanCats.map(c => c.id));
        try {
          const existingRes = await firebaseFetch(buildSafeRtdbPath("categories"), { cache: "no-store" });
          if (existingRes.ok) {
            const existingRaw = await existingRes.json();
            const existingList = Array.isArray(existingRaw)
              ? existingRaw.filter(Boolean)
              : (existingRaw && typeof existingRaw === "object" ? Object.values(existingRaw).filter(Boolean) : []);
            for (const ex of existingList) {
              if (ex && ex.id && (ex.deleted_at || ex.deleted === true) && !incomingIds.has(ex.id)) {
                mergedCats.push(ex);
              }
            }
          }
        } catch (e) {}

        assertSafeRtdbPayload(mergedCats);
        const catRes = await firebaseFetch(buildSafeRtdbPath("categories"), {
          method: "PUT",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(mergedCats)
        });

        if (!catRes.ok) {
          return res.status(502).json({ success: false, error: "تعذر حفظ تصنيفات المنتجات على السحابة." });
        }

        await bumpSyncMetadata("categories_update");
        await recordAuditLog({
          action: "categories_updated",
          entityType: "category",
          entityId: "categories",
          entityName: `${cleanCats.filter(c => !c.deleted_at).length} قسم`,
          actor,
          details: `تحديث قائمة الأقسام (${cleanCats.filter(c => !c.deleted_at).length} قسم نشط)`
        });
        return res.status(200).json({
          success: true,
          updated: "categories",
          categories: cleanCats.filter(c => !c.deleted_at && c.deleted !== true)
        });
      }

      // SUB-CASE B: SHOWROOM SETTINGS UPDATE
      if (body.type === "settings" || body.settings || body.phone || body.whatsapp) {
        const raw = body.settings || body || {};

        // 1. Business-Critical Numeric Bounds Validation (Axis 3)
        if (raw.freeShippingThreshold !== undefined) {
          const thresh = Number(raw.freeShippingThreshold);
          if (isNaN(thresh) || !Number.isFinite(thresh) || thresh < 0 || thresh > 1000000) {
            return res.status(400).json({
              success: false,
              error: "قيمة حد الشحن المجاني غير صالحة. يجب أن تكون رقماً موجباً بين 0 و 1,000,000 ج.م."
            });
          }
        }

        if (raw.shippingFee !== undefined) {
          const fee = Number(raw.shippingFee);
          if (isNaN(fee) || !Number.isFinite(fee) || fee < 0 || fee > 10000) {
            return res.status(400).json({
              success: false,
              error: "قيمة مصاريف الشحن غير صالحة. يجب أن تكون رقماً موجباً بين 0 و 10,000 ج.م."
            });
          }
        }

        if (raw.taxRate !== undefined) {
          const tax = Number(raw.taxRate);
          if (isNaN(tax) || !Number.isFinite(tax) || tax < 0 || tax > 100) {
            return res.status(400).json({
              success: false,
              error: "نسبة الضريبة غير صالحة. يجب أن تكون رقماً بين 0 و 100%."
            });
          }
        }

        // 2. Stored XSS & Dangerous Protocol Validation (Axis 3)
        const urlFields = ["mapUrl", "mapEmbedUrl", "logo", "banner"];
        for (const uf of urlFields) {
          if (raw[uf]) {
            const val = String(raw[uf]).trim();
            if (val && !val.startsWith("https://")) {
              return res.status(400).json({
                success: false,
                error: `الرابط المُدخل في '${uf}' غير آمن. يجب أن يبدأ ببروتوكول https:// حصراً.`
              });
            }
          }
        }

        const socialRaw = raw.social || {};
        for (const sf of ["facebook", "instagram", "tiktok"]) {
          if (socialRaw[sf]) {
            const val = String(socialRaw[sf]).trim();
            if (val && !val.startsWith("https://")) {
              return res.status(400).json({
                success: false,
                error: `رابط منصة '${sf}' غير آمن. يجب أن يبدأ ببروتوكول https:// حصراً.`
              });
            }
          }
        }

        // Enforce Super Admin only for Guide/FAQ CMS and Sales Baseline Reset
        const isSuperAdminActor = admin.isSuperAdmin !== false && admin.adminLevel !== "sub_admin";
        const isUpdatingSuperOnlyFields = (
          raw.lightingGuide !== undefined ||
          raw.faqSection !== undefined ||
          raw.salesResetAt !== undefined
        );
        if (isUpdatingSuperOnlyFields && !isSuperAdminActor) {
          return res.status(403).json({
            success: false,
            code: "SUPER_ADMIN_ONLY",
            error: "تعديل دليل الإضاءة أو الأسئلة الشائعة أو تصفير عداد المبيعات متاح للسوبر أدمن فقط."
          });
        }

        // Load existing settings so partial updates preserve untouched sections
        let existingSettings = {};
        try {
          const exRes = await firebaseFetch(buildSafeRtdbPath("settings"), { cache: "no-store" });
          if (exRes.ok) {
            const parsedEx = await exRes.json();
            if (parsedEx && typeof parsedEx === "object" && !Array.isArray(parsedEx)) {
              existingSettings = parsedEx;
            }
          }
        } catch (e) {}

        const mergedRaw = {
          ...existingSettings,
          ...raw,
          social: {
            ...(existingSettings.social || {}),
            ...(socialRaw || {})
          }
        };

        const safeLightingGuide = raw.lightingGuide !== undefined
          ? sanitizeLightingGuide(raw.lightingGuide)
          : sanitizeLightingGuide(existingSettings.lightingGuide);
        const safeFaqSection = raw.faqSection !== undefined
          ? sanitizeFaqSection(raw.faqSection)
          : sanitizeFaqSection(existingSettings.faqSection);
        const safeSalesResetAt = raw.salesResetAt !== undefined
          ? (Number.isFinite(Number(raw.salesResetAt)) && Number(raw.salesResetAt) >= 0 ? Math.floor(Number(raw.salesResetAt)) : 0)
          : (Number.isFinite(Number(existingSettings.salesResetAt)) && Number(existingSettings.salesResetAt) > 0 ? Math.floor(Number(existingSettings.salesResetAt)) : 0);

        // 3. Strict Whitelist Construction (CWE-915 Mass Assignment Mitigation)
        const safeSettings = {
          phone: String(mergedRaw.phone || "").trim().replace(/[<>]/g, "").slice(0, 25),
          whatsapp: String(mergedRaw.whatsapp || "").trim().replace(/[^0-9]/g, "").slice(0, 20),
          email: String(mergedRaw.email || "").trim().toLowerCase().slice(0, 100),
          addressAr: String(mergedRaw.addressAr || "").trim().replace(/[<>]/g, "").slice(0, 200),
          addressEn: String(mergedRaw.addressEn || "").trim().replace(/[<>]/g, "").slice(0, 200),
          workingHoursAr: String(mergedRaw.workingHoursAr || mergedRaw.workingHours || "").trim().replace(/[<>]/g, "").slice(0, 100),
          workingHoursEn: String(mergedRaw.workingHoursEn || "").trim().replace(/[<>]/g, "").slice(0, 100),
          storeNameAr: String(mergedRaw.storeNameAr || "معرض قاصد كريم").trim().replace(/[<>]/g, "").slice(0, 100),
          storeNameEn: String(mergedRaw.storeNameEn || "Kased Karim Showroom").trim().replace(/[<>]/g, "").slice(0, 100),
          announcement: String(mergedRaw.announcement || "").trim().replace(/[<>]/g, "").slice(0, 200),
          googleClientId: typeof mergedRaw.googleClientId === "string" && mergedRaw.googleClientId.trim().endsWith(".apps.googleusercontent.com")
            ? mergedRaw.googleClientId.trim().slice(0, 150)
            : "",
          mapUrl: mergedRaw.mapUrl ? String(mergedRaw.mapUrl).trim().slice(0, 500) : "",
          mapEmbedUrl: mergedRaw.mapEmbedUrl ? String(mergedRaw.mapEmbedUrl).trim().slice(0, 800) : "",
          freeShippingThreshold: Number.isFinite(Number(mergedRaw.freeShippingThreshold)) ? Math.max(0, Math.min(1000000, Number(mergedRaw.freeShippingThreshold))) : 5000,
          social: {
            facebook: mergedRaw.social?.facebook ? String(mergedRaw.social.facebook).trim().slice(0, 200) : "",
            instagram: mergedRaw.social?.instagram ? String(mergedRaw.social.instagram).trim().slice(0, 200) : "",
            tiktok: mergedRaw.social?.tiktok ? String(mergedRaw.social.tiktok).trim().slice(0, 200) : "",
            designerUrl: "https://karimodesign.vercel.app/"
          },
          ...(safeLightingGuide ? { lightingGuide: safeLightingGuide } : {}),
          ...(safeFaqSection ? { faqSection: safeFaqSection } : {}),
          ...(safeSalesResetAt > 0 ? { salesResetAt: safeSalesResetAt } : {}),
          updatedAt: Date.now()
        };

        assertSafeRtdbPayload(safeSettings);
        const setRes = await firebaseFetch(buildSafeRtdbPath("settings"), {
          method: "PUT",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(safeSettings)
        });

        if (!setRes.ok) {
          return res.status(502).json({ success: false, error: "تعذر حفظ إعدادات المعرض على السحابة." });
        }

        await bumpSyncMetadata("settings_update");
        if (isUpdatingSuperOnlyFields) {
          await recordAuditLog({
            action: raw.salesResetAt !== undefined ? "sales_baseline_reset" : "guide_faq_updated",
            entityType: "settings",
            entityId: "settings",
            entityName: raw.salesResetAt !== undefined ? "تصفير عداد المبيعات" : "دليل الإضاءة والأسئلة الشائعة",
            actor,
            details: raw.salesResetAt !== undefined
              ? "تصفير إحصائيات المبيعات والعائد والوحدات المباعة لبدء التشغيل الفعلي"
              : "تحديث محتوى دليل اختيار النجف والإضاءة المعمارية والأسئلة الشائعة"
          });
        }
        return res.status(200).json({ success: true, updated: "settings", settings: safeSettings });
      }

      return res.status(400).json({ success: false, error: "نوع حزمة البيانات غير صالح (مطلوب categories أو settings)." });
    }

    // -------------------------------------------------------------------------
    // 3. DELETE: Strict 2-Layer Category Deletion Engine (ADMIN ONLY)
    //    Layer 1: Referential Integrity Guard (409 Conflict if products or child subcategories exist)
    //    Layer 2: Mandatory Soft Delete (deleted_at + deleted_by; NEVER Hard Delete)
    // -------------------------------------------------------------------------
    if (req.method === "DELETE") {
      const admin = verifyAdminRequest(req);
      if (!admin) {
        return res.status(401).json({
          success: false,
          error: "غير مصرح بالوصول. يلزم صلاحيات الإدارة لحذف الأقسام."
        });
      }
      const actor = getAdminActor(admin);

      const isForceHard = req.query?.force_hard === "1" || req.query?.force_hard === "true" || (req.body && req.body.forceHard === true);
      if (isForceHard) {
        return res.status(403).json({
          success: false,
          code: "HARD_DELETE_DISABLED",
          error: "الحذف الفيزيائي النهائي (Hard Delete) للأقسام معطل تماماً لحماية البيانات وسجل التدقيق."
        });
      }

      const targetType = req.query?.type || (req.body && req.body.type) || "categories";
      if (targetType !== "categories") {
        return res.status(400).json({ success: false, error: "عملية الحذف متاحة فقط للأقسام (type=categories)." });
      }

      const rawId = req.query?.id || (req.body && req.body.id);
      if (typeof rawId !== "string" || !rawId.trim()) {
        return res.status(400).json({ success: false, error: "معرف القسم مطلوب لإجراء الحذف." });
      }

      const safeCatId = sanitizePathId(rawId);
      if (!safeCatId || safeCatId === "all") {
        return res.status(400).json({ success: false, error: "لا يمكن حذف هذا القسم أو المعرف غير صالح." });
      }

      // 1. Fetch Categories & Products in parallel (Fail-Closed)
      let catList = [];
      let prodList = [];
      try {
        const [catRes, prodRes] = await Promise.all([
          firebaseFetch(buildSafeRtdbPath("categories"), { cache: "no-store", timeoutMs: 4000 }),
          firebaseFetch(buildSafeRtdbPath("products"), { cache: "no-store", timeoutMs: 4000 })
        ]);
        if (!catRes.ok || !prodRes.ok) {
          return res.status(503).json({
            success: false,
            error: "تعذر إتمام فحص ارتباطات القسم في قاعدة البيانات حالياً. تم رفض الحذف احترازياً (Fail-Closed)."
          });
        }
        const rawCats = await catRes.json();
        const rawProds = await prodRes.json();
        catList = Array.isArray(rawCats)
          ? rawCats.filter(Boolean)
          : (rawCats && typeof rawCats === "object" ? Object.values(rawCats).filter(Boolean) : []);
        prodList = Array.isArray(rawProds)
          ? rawProds.filter(Boolean)
          : (rawProds && typeof rawProds === "object" ? Object.values(rawProds).filter(Boolean) : []);
      } catch (err) {
        return res.status(503).json({
          success: false,
          error: "تعذر إتمام فحص ارتباطات القسم حالياً. تم رفض الحذف احترازياً."
        });
      }

      const targetIdx = catList.findIndex(c => c && String(c.id) === safeCatId);
      if (targetIdx === -1) {
        return res.status(404).json({ success: false, error: "القسم المطلوب حذفه غير موجود." });
      }

      const targetCat = catList[targetIdx];
      if (targetCat.deleted_at || targetCat.deleted === true) {
        return res.status(409).json({
          success: false,
          alreadyDeleted: true,
          deleted_at: targetCat.deleted_at || null,
          deleted_by: targetCat.deleted_by || null,
          error: "هذا القسم محذوف لطيفاً بالفعل ومحفوظ في قاعدة البيانات."
        });
      }

      // 2. LAYER 1 GUARD: Check Linked Products (active + historical) and Child Subcategories
      let activeProducts = 0;
      let historicalProducts = 0;
      for (const p of prodList) {
        if (!p) continue;
        const pCat = String(p.category || p.category_id || "");
        if (pCat === safeCatId) {
          if (p.deleted_at || p.deleted === true) {
            historicalProducts++;
          } else {
            activeProducts++;
          }
        }
      }
      const totalProducts = activeProducts + historicalProducts;
      const childSubcategories = catList.filter(
        c => c && !c.deleted_at && c.deleted !== true && String(c.parentId || "") === safeCatId
      ).length;

      if (totalProducts > 0 || childSubcategories > 0) {
        const parts = [];
        if (activeProducts > 0) parts.push(`منتجات نشطة (${activeProducts})`);
        if (historicalProducts > 0) parts.push(`منتجات مؤرشفة (${historicalProducts})`);
        if (childSubcategories > 0) parts.push(`أقسام فرعية (${childSubcategories})`);
        const linkedSummary = parts.join("، ");
        const relations = {
          products: totalProducts,
          activeProducts,
          historicalProducts,
          subcategories: childSubcategories,
          hasRelations: true
        };

        await recordAuditLog({
          action: "category_delete_blocked",
          entityType: "category",
          entityId: safeCatId,
          entityName: targetCat.name || safeCatId,
          actor,
          details: `تم رفض حذف القسم "${targetCat.name || safeCatId}" لوجود ارتباطات في: ${linkedSummary}`,
          meta: { products: totalProducts, subcategories: childSubcategories }
        });

        return res.status(409).json({
          success: false,
          blocked: true,
          code: "REFERENTIAL_INTEGRITY_BLOCKED",
          error: `تم رفض حذف القسم (الطبقة الأولى للحماية): لا يمكن حذف قسم "${targetCat.name || safeCatId}" لوجود ارتباطات له في: ${linkedSummary}. يرجى نقل المنتجات أو الأقسام الفرعية أولاً.`,
          relations
        });
      }

      // 3. LAYER 2 PROTECTION: Mandatory Soft Delete (NEVER remove from DB)
      const nowIso = new Date().toISOString();
      catList[targetIdx] = {
        ...targetCat,
        active: false,
        deleted_at: nowIso,
        deleted_by: actor,
        updatedAt: Date.now()
      };

      assertSafeRtdbPayload(catList);
      const saveRes = await firebaseFetch(buildSafeRtdbPath("categories"), {
        method: "PUT",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(catList)
      });

      if (!saveRes.ok) {
        return res.status(502).json({ success: false, error: "تعذر تنفيذ الحذف اللطيف للقسم على السحابة." });
      }

      await bumpSyncMetadata("category_soft_delete");
      await recordAuditLog({
        action: "category_soft_deleted",
        entityType: "category",
        entityId: safeCatId,
        entityName: targetCat.name || safeCatId,
        actor,
        details: `حذف لطيف (Soft Delete) للقسم "${targetCat.name || safeCatId}" بعد التأكد من عدم وجود ارتباطات (تاريخ الحذف: ${nowIso})`,
        meta: { deleted_at: nowIso, deleted_by: actor }
      });

      return res.status(200).json({
        success: true,
        softDeleted: true,
        hardDeleted: false,
        id: safeCatId,
        deleted_at: nowIso,
        deleted_by: actor,
        message: `تم تنفيذ الحذف اللطيف (Soft Delete) للقسم "${targetCat.name || safeCatId}" بنجاح مع تسجيل التاريخ والمستخدم وحفظه في قاعدة البيانات.`
      });
    }

    // 4. Reject all unhandled HTTP methods (Axis 1: ASVS 13.1)
    return res.status(405).json({ success: false, error: "طريقة الطلب غير مسموح بها (Method Not Allowed)." });
  } catch (err) {
    // Axis 8: Zero-leakage log hygiene.
    safeLogError("/api/settings", requestId, err);
    return res.status(500).json({
      success: false,
      ok: false,
      error: "حدث خطأ داخلي أثناء معالجة إعدادات المعرض.",
      requestId
    });
  }
}

export default withApiHardening(settingsHandler, {
  allowedMethods: ["GET", "PUT", "POST", "PATCH", "DELETE"],
  maxBodyBytes: 128 * 1024,
  maxDepth: 6,
  maxKeys: 600,
  context: "/api/settings"
});
