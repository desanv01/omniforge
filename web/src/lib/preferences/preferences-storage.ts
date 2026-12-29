"use client";

import { getClientCookie, setClientCookie } from "../cookie.client";
import { getLocalStorageValue, setLocalStorageValue } from "../local-storage.client";
import {
  PREFERENCE_PERSISTENCE,
  PREFERENCE_VALUES,
  type PreferenceKey,
  type PreferenceValueMap,
} from "./preferences-config";

export function persistPreference<K extends PreferenceKey>(key: K, value: PreferenceValueMap[K]): boolean {
  const allowed: readonly string[] = PREFERENCE_VALUES[key];
  if (!allowed.includes(value)) return false;
  try {
    switch (PREFERENCE_PERSISTENCE[key]) {
      case "client-cookie":
      case "server-cookie":
        setClientCookie(key, value);
        return getClientCookie(key) === value;
      case "localStorage":
        setLocalStorageValue(key, value);
        return getLocalStorageValue(key) === value;
      default:
        return false;
    }
  } catch {
    return false;
  }
}
