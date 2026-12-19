import { preferences } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { N2nProfile, DEFAULT_PROFILE, cloneProfile, normalizeProfile } from './N2nProfile';

const STORE_NAME = 'n2n6_profiles_store';
const KEY_PROFILES = 'profiles_json';
const KEY_ACTIVE_ID = 'active_profile_id';

export interface ProfileStoreData {
  profiles: N2nProfile[];
  activeId: string;
}

export async function loadProfiles(context: common.Context): Promise<ProfileStoreData> {
  try {
    const pref = await preferences.getPreferences(context, STORE_NAME);
    const raw = (await pref.get(KEY_PROFILES, '')) as string;
    const savedActiveId = (await pref.get(KEY_ACTIVE_ID, '')) as string;

    if (raw && raw.length > 0) {
      const parsed = JSON.parse(raw) as Partial<N2nProfile>[];
      if (Array.isArray(parsed) && parsed.length > 0) {
        let needSave = false;
        const normalized: N2nProfile[] = parsed.map((p) => {
          if (!p.mac || p.mac.trim().length === 0) {
            needSave = true;
          }
          return normalizeProfile(p);
        });
        const hasActive = normalized.some((p) => p.id === savedActiveId);
        const activeId = hasActive ? savedActiveId : normalized[0].id;
        if (needSave) {
          await saveProfiles(context, normalized, activeId);
        }
        return {
          profiles: normalized,
          activeId: activeId
        };
      }
    }
  } catch (_err) {
    // 读取失败时回退到默认配置
  }
  const initial = cloneProfile(DEFAULT_PROFILE);
  await saveProfiles(context, [initial], initial.id);
  return {
    profiles: [initial],
    activeId: initial.id
  };
}

export async function saveProfiles(
  context: common.Context,
  profiles: N2nProfile[],
  activeId: string
): Promise<void> {
  try {
    const pref = await preferences.getPreferences(context, STORE_NAME);
    await pref.put(KEY_PROFILES, JSON.stringify(profiles));
    await pref.put(KEY_ACTIVE_ID, activeId);
    await pref.flush();
  } catch (_err) {
    // 忽略持久化异常
  }
}
