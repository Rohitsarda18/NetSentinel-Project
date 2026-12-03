export const ADMIN_ONLY_PAGES = new Set(["apisecurity", "users", "settings"]);

export function isAdmin(user) {
  return user?.role === "admin";
}

export function isAnalystOrAdmin(user) {
  return user?.role === "admin" || user?.role === "analyst";
}

export function canAccessPage(user, pageId) {
  if (!user) return false;
  if (ADMIN_ONLY_PAGES.has(pageId)) {
    return isAdmin(user);
  }
  return true;
}

export function getRoleDisplayName(role) {
  switch (role) {
    case "admin":
      return "Administrator";
    case "analyst":
      return "Tier-2 SOC Analyst";
    case "viewer":
      return "SOC Viewer";
    default:
      return role || "Unknown";
  }
}
