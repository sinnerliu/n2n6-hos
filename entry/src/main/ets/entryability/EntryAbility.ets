import { AbilityConstant, UIAbility, Want } from '@kit.AbilityKit';
import { window } from '@kit.ArkUI';
import { commonEventManager, BusinessError } from '@kit.BasicServicesKit';
import { hilog } from '@kit.PerformanceAnalysisKit';

const DOMAIN = 0xFF00;
const TAG = 'N2N6_ENTRY';
const EVENT_UI_VISIBILITY = 'com.sinnerliu.n2n6hos.UI_VISIBILITY';

export default class EntryAbility extends UIAbility {
  onCreate(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onCreate');
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onWindowStageCreate');
    windowStage.loadContent('pages/Index', (err) => {
      if (err.code) {
        hilog.error(DOMAIN, TAG, '加载主页失败: %{public}s', JSON.stringify(err));
      }
    });
  }

  onForeground(): void {
    commonEventManager.publish(EVENT_UI_VISIBILITY, {
      parameters: { visible: true }
    }, (_err: BusinessError) => {});
  }

  onBackground(): void {
    commonEventManager.publish(EVENT_UI_VISIBILITY, {
      parameters: { visible: false }
    }, (_err: BusinessError) => {});
  }

  onDestroy(): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onDestroy');
  }
}
