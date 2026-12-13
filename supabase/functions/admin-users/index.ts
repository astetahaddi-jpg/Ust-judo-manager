
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const allowedRoles = ["admin", "coach", "referee", "viewer"];

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const response = (data: unknown, status = 200) =>
    new Response(JSON.stringify(data), {
      status,
      headers: {
        ...corsHeaders,
        "Content-Type": "application/json",
      },
    });

  try {
    if (req.method !== "POST") {
      return response({ error: "Method not allowed" }, 405);
    }

    const url = Deno.env.get("SUPABASE_URL")!;
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

    const authHeader = req.headers.get("Authorization");

    if (!authHeader) {
      return response({ error: "Unauthorized" }, 401);
    }

    const authClient = createClient(url, anonKey);

    const {
      data: { user },
      error: authError,
    } = await authClient.auth.getUser(
      authHeader.replace("Bearer ", "")
    );

    if (authError || !user) {
      return response({ error: "Invalid session" }, 401);
    }

    const db = createClient(url, serviceKey);

    const { data: admin, error: adminError } = await db
      .from("profiles")
      .select("id, role, club_id")
      .eq("id", user.id)
      .single();

    if (adminError || admin?.role !== "admin") {
      return response({ error: "Admin access required" }, 403);
    }

    const body = await req.json();

    if (body.action === "list") {
      const { data, error } =
        await db.auth.admin.listUsers({
          page: Number(body.page) || 1,
          perPage: 50,
        });

      if (error) throw error;

      const { data: profiles, error: pError } = await db
        .from("profiles")
        .select("id, full_name, role, club_id");

      if (pError) throw pError;

      const users = data.users.map((u) => {
        const p = profiles.find((x) => x.id === u.id);

        return {
          id: u.id,
          email: u.email,
          created_at: u.created_at,
          last_sign_in_at: u.last_sign_in_at,
          full_name: p?.full_name || "",
          role: p?.role || "coach",
          club_id: p?.club_id || null,
        };
      });

      return response({ success: true, users });
    }

    if (body.action === "create") {
      const { email, password, full_name } = body;
      const role = body.role || "coach";

      if (!email || !password || password.length < 8) {
        return response({ error: "Invalid email or password" }, 400);
      }

      if (!allowedRoles.includes(role)) {
        return response({ error: "Invalid role" }, 400);
      }

      const { data, error } =
        await db.auth.admin.createUser({
          email,
          password,
          email_confirm: true,
          user_metadata: { full_name },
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
        await db.auth.admin.deleteUser(data.user.id);
        throw profileError;
      }

      return response({
        success: true,
        message: "User created",
        user_id: data.user.id,
      });
    }

    if (body.action === "update") {
      const { user_id, role, club_id, full_name } = body;

      if (!user_id) {
        return response({ error: "User ID required" }, 400);
      }

      if (user_id === user.id && role && role !== "admin") {
        return response({ error: "Cannot remove your own admin role" }, 403);
      }

      if (role && !allowedRoles.includes(role)) {
        return response({ error: "Invalid role" }, 400);
      }

      const updates: Record<string, unknown> = {};

      if (role !== undefined) updates.role = role;
      if (club_id !== undefined) updates.club_id = club_id;
      if (full_name !== undefined) updates.full_name = full_name;

      const { error } = await db
        .from("profiles")
        .update(updates)
        .eq("id", user_id);

      if (error) throw error;

      return response({ success: true, message: "User updated" });
    }

    if (body.action === "delete") {
      const user_id = body.user_id;

      if (!user_id || user_id === user.id) {
        return response({ error: "Invalid user ID" }, 400);
      }

      const { error } =
        await db.auth.admin.deleteUser(user_id);

      if (error) throw error;

      return response({ success: true, message: "User deleted" });
    }

    return response({ error: "Unknown action" }, 400);

  } catch (error) {
    console.error(error);

    return response({
      success: false,
      error: error instanceof Error
        ? error.message
        : "Internal server error",
    }, 500);
  }
});
