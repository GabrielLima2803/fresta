import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as MessageTray from 'resource:///org/gnome/shell/ui/messageTray.js';

import { toDetails, toTitle } from '../lib/report.js';

export class Notifier {
  constructor(onActivated) {
    this._onActivated = onActivated;
    this._source = null;
  }

  notify(finding, firewall) {
    const source = this._ensureSource();
    const notification = new MessageTray.Notification({
      source,
      title: `Porta exposta: ${toTitle(finding)}`,
      body: toDetails(finding, firewall).join('. '),
      urgency: MessageTray.Urgency.HIGH,
    });
    notification.connect('activated', this._onActivated);
    source.addNotification(notification);
  }

  destroy() {
    this._source?.destroy();
  }

  // O GNOME destrói a fonte quando a última notificação some.
  _ensureSource() {
    if (this._source) return this._source;

    this._source = new MessageTray.Source({ title: 'Fresta', iconName: 'security-low-symbolic' });
    this._source.connect('destroy', () => {
      this._source = null;
    });
    Main.messageTray.add(this._source);
    return this._source;
  }
}
