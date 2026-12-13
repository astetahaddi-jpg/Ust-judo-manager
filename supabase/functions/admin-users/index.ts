
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

// الصلاحيات المسموح بإدارتها من خلال هذه الدالة
const allowedRoles = ["coach", "referee"];

Deno.serve(async (req: Request) => {
  const response = (data: unknown, status = 200) =>
    new Response(JSON.stringify(data), {
      status,
      headers: {
        ...corsHeaders,
        "Content-Type": "application/json",
      },
    });

  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    if (req.method !== "POST") {
      return response({ error: "Method not allowed" }, 405);
    }

    const url = Deno.env.get("SUPABASE_URL");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    if (!url || !anonKey || !serviceKey) {
      console.error("Missing Supabase environment variables");
      return response({ error: "Server configuration error" }, 500);
    }

    // التحقق من جلسة المستخدم
    const authHeader = req.headers.get("Authorization");

    if (!authHeader || !/^Bearer\s+/i.test(authHeader)) {
      return response({ error: "Unauthorized" }, 401);
    }

    const token = authHeader.replace(/^Bearer\s+/i, "");

    const authClient = createClient(url, anonKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    const {
      data: { user },
      error: authError,
    } = await authClient.auth.getUser(token);

    if (authError || !user) {
      return response({ error: "Invalid session" }, 401);
    }

    // اتصال إداري بالخادم فقط
    const db = createClient(url, serviceKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    });

    // التحقق من صلاحية المدير من جدول profiles
    const { data: admin, error: adminError } = await db
      .from("profiles")
      .select("id, role, club_id")
      .eq("id", user.id)
      .maybeSingle();

    if (adminError) {
      console.error("Admin profile lookup error:", adminError);
      return response({ error: "Could not verify admin profile" }, 500);
    }

    if (!admin || admin.role !== "admin") {
      return response({ error: "Admin access required" }, 403);
    }

    const body = await req.json();

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return response({ error: "Invalid request body" }, 400);
    }

    // ==========================================
    // LIST USERS
    // ==========================================
    if (body.action === "list") {
      const page = Math.max(1, Number(body.page) || 1);

      const { data, error } = await db.auth.admin.listUsers({
        page,
        perPage: 50,
      });

      if (error) throw error;

      const { data: profiles, error: pError } = await db
        .from("profiles")
        .select("id, full_name, role, club_id");

      if (pError) throw pError;

      const users = data.users.map((u) => {
        const profile = profiles.find((p) => p.id === u.id);

        return {
          id: u.id,
          email: u.email,
          created_at: u.created_at,
          last_sign_in_at: u.last_sign_in_at,
          full_name: profile?.full_name || "",
          role: profile?.role || "coach",
          club_id: profile?.club_id || null,
        };
      });

      return response({
        success: true,
        users,
        page,
      });
    }

    // ==========================================
    // CREATE USER
    // ==========================================
    if (body.action === "create") {
      const { email, password, full_name } = body;
      const role = body.role || "coach";

      if (
        typeof email !== "string" ||
        !email.trim() ||
        typeof password !== "string" ||
        password.length < 8
      ) {
        return response(
          { error: "Invalid email or password" },
          400
        );
      }

      // لا يسمح بإنشاء مدير عام أو مستخدم viewer
      if (!allowedRoles.includes(role)) {
        return response(
          { error: "Only coach and referee roles are allowed" },
          403
        );
      }

      const { data, error } = await db.auth.admin.createUser({
        email: email.trim(),
        password,
        email_confirm: true,
        user_metadata: {
          full_name: full_name || "",
        },
      });

      if (error) throw error;

      const { error: profileError } = await db
        .from("profiles")
        .upsert({
          id: data.user.id,
          full_name: full_name || "",
          role,
          club_id: body.club_id || admin.club_id || null,
        });

      if (profileError) {
        // التراجع عن إنشاء الحساب إذا فشل إنشاء الملف الشخصي
        const { error: deleteError } =
          await db.auth.admin.deleteUser(data.user.id);

        if (deleteError) {
          console.error(
            "Failed to rollback user creation:",
            deleteError
          );
        }

        throw profileError;
      }

      return response({
        success: true,
        message: "User created",
        user_id: data.user.id,
      });
    }

    // ==========================================
    // UPDATE USER
    // ==========================================
    if (body.action === "update") {
      const { user_id, role, club_id, full_name } = body;

      if (!user_id || typeof user_id !== "string") {
        return response({ error: "User ID required" }, 400);
      }

      // حماية حساب المدير الحالي
      if (user_id === user.id) {
        return response(
          { error: "You cannot modify your own account here" },
          403
        );
      }

      // لا يسمح بأي صلاحية غير مدرب أو حكم
      if (role !== undefined && !allowedRoles.includes(role)) {
        return response(
          { error: "Only coach and referee roles are allowed" },
          403
        );
      }

      // جلب الحساب المستهدف والتحقق من وجوده
      const { data: targetProfile, error: targetError } = await db
        .from("profiles")
        .select("id, role")
        .eq("id", user_id)
        .maybeSingle();

      if (targetError) throw targetError;

      if (!targetProfile) {
        return response({ error: "User profile not found" }, 404);
      }

      // حماية جميع حسابات المديرين
      if (targetProfile.role === "admin") {
        return response(
          { error: "Admin accounts cannot be modified" },
          403
        );
      }

      if (!allowedRoles.includes(targetProfile.role)) {
        return response(
          { error: "This account cannot be managed here" },
          403
        );
      }

      const updates: Record<string, unknown> = {};

      if (role !== undefined) {
        updates.role = role;
      }

      if (club_id !== undefined) {
        updates.club_id = club_id || null;
      }

      if (full_name !== undefined) {
        updates.full_name = full_name;
      }

      if (Object.keys(updates).length === 0) {
        return response({ error: "No changes provided" }, 400);
      }

      const { error } = await db
        .from("profiles")
        .update(updates)
        .eq("id", user_id);

      if (error) throw error;

      return response({
        success: true,
        message: "User updated",
      });
    }

    // ==========================================
    // DELETE USER
    // ==========================================
    if (body.action === "delete") {
      const user_id = body.user_id;

      if (!user_id || typeof user_id !== "string") {
        return response({ error: "Invalid user ID" }, 400);
      }

      // حماية حساب المدير الحالي
      if (user_id === user.id) {
        return response(
          { error: "You cannot delete your own account" },
          403
        );
      }

      // التحقق من الحساب المستهدف
      const { data: targetProfile, error: targetError } = await db
        .from("profiles")
        .select("id, role")
        .eq("id", user_id)
        .maybeSingle();

      if (targetError) throw targetError;

      if (!targetProfile) {
        return response({ error: "User profile not found" }, 404);
      }

      // منع حذف جميع حسابات المديرين
      if (targetProfile.role === "admin") {
        return response(
          { error: "Admin accounts cannot be deleted" },
          403
        );
      }

      if (!allowedRoles.includes(targetProfile.role)) {
        return response(
          { error: "This account cannot be deleted here" },
          403
        );
      }

      const { error } = await db.auth.admin.deleteUser(user_id);

      if (error) throw error;

      return response({
        success: true,
        message: "User deleted",
      });
    }

    return response({ error: "Unknown action" }, 400);

  } catch (error) {
    console.error("admin-users error:", error);

    return response(
      {
        success: false,
        error:
          error instanceof Error
            ? error.message
            : "Internal server error",
      },
      500
    );
  }
});
