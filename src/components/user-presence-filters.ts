import type {UserPresence} from "@/server/user-presence";

export const labels = {
  all: "All users", online: "Online", recent: "Recently active", offline: "Offline",
  never: "Never connected", unreachable: "Router unreachable", unknown: "Unknown",
  expiring: "Expiring soon", expired: "Expired", near: "Near quota", quota: "Quota reached", disabled: "Disabled"
};
export type UserFilter = keyof typeof labels;

// Keep warnings independent so expiring users still count as online.
export function connectionState(user:UserPresence) {
  if (user.status==="offline") return user.activity ?? "offline";
  if (user.status==="unknown" && user.unreachable) return "unreachable";
  return user.status;
}

export function matchesFilter(user:UserPresence, filter:UserFilter) {
  if (filter==="all") return true;
  if (filter==="expiring") return user.expiringSoon;
  if (filter==="near") return user.nearQuota;
  return connectionState(user)===filter;
}

export function userCounts(users:UserPresence[]) {
  const counts:Record<UserFilter,number> = {
    all:users.length, online:0, recent:0, offline:0, never:0, unreachable:0, unknown:0,
    expiring:0, expired:0, near:0, quota:0, disabled:0
  };
  for (const user of users) {
    counts[connectionState(user)]++;
    if (user.expiringSoon) counts.expiring++;
    if (user.nearQuota) counts.near++;
  }
  return counts;
}
