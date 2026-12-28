import Clutter from 'gi://Clutter';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Pango from 'gi://Pango';
import St from 'gi://St';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

import { FrestaCli } from '../lib/cli.js';
import {
  ERROR_PANEL,
  findingsNeedingAttention,
  findNew,
  parseHistory,
  parseReport,
  toDetails,
  toEventText,
  toFirewallText,
  toHeadline,
  toNotices,
  toPanel,
  toTitle,
  trustedFindings,
} from '../lib/report.js';
import { Notifier } from './notifier.js';

const REFRESH_SECONDS = 15;
const HISTORY_LIMIT = 5;
const MENU_ALIGNMENT = 0.5;

export const Indicator = GObject.registerClass(
  class Indicator extends PanelMenu.Button {
    _init() {
      super._init(MENU_ALIGNMENT, 'Fresta');

      this._cli = new FrestaCli();
      this._notifier = new Notifier(() => this.menu.open());
      this._seenIds = null;
      this._lastOutput = null;
      this._isRefreshing = false;

      this._icon = new St.Icon({ style_class: 'system-status-icon' });
      this._count = new St.Label({ y_align: Clutter.ActorAlign.CENTER, visible: false });
      const box = new St.BoxLayout({ style_class: 'panel-status-indicators-box' });
      box.add_child(this._icon);
      box.add_child(this._count);
      this.add_child(box);
      this._showPanel({ icon: 'security-medium-symbolic', style: '', count: 0 });

      this._timerId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, REFRESH_SECONDS, () => {
        this._refresh();
        return GLib.SOURCE_CONTINUE;
      });
      this._refresh();
    }

    destroy() {
      GLib.source_remove(this._timerId);
      this._cli.cancel();
      this._notifier.destroy();
      super.destroy();
    }

    async _refresh() {
      if (this._isRefreshing) return;
      this._isRefreshing = true;
      try {
        const output = await this._cli.scan();
        // Redesenhar sem mudança fecharia o item que a pessoa está lendo.
        if (this._cli.isCancelled || output === this._lastOutput) return;
        const history = await this._readHistory();
        if (!this._cli.isCancelled) this._update(output, history);
      } catch (error) {
        if (!this._cli.isCancelled) this._showError(error);
      } finally {
        this._isRefreshing = false;
      }
    }

    // Sem histórico, o relatório continua valendo.
    async _readHistory() {
      try {
        return parseHistory(await this._cli.history(HISTORY_LIMIT)).map((event) => toEventText(event));
      } catch (error) {
        return [`Histórico indisponível: ${error.message}`];
      }
    }

    _update(output, history) {
      const report = parseReport(output);
      for (const finding of findNew(report, this._seenIds)) {
        this._notifier.notify(finding, report.firewall);
      }
      this._seenIds = new Set(findingsNeedingAttention(report).map((finding) => finding.id));

      this._showPanel(toPanel(report));
      this._showReport(report, history);
      this._lastOutput = output;
    }

    _showPanel({ icon, style, count }) {
      this._icon.icon_name = icon;
      this._icon.style_class = `system-status-icon ${style}`;
      this._count.text = String(count);
      this._count.style_class = style;
      this._count.visible = count > 0;
    }

    _showReport(report, history) {
      this.menu.removeAll();
      this._addText(toHeadline(report), 'fresta-headline');
      this._addText(toFirewallText(report), 'fresta-detail');
      for (const notice of toNotices(report)) this._addText(notice, 'fresta-notice');
      for (const note of report.incomplete) this._addText(`Análise incompleta: ${note}`, 'fresta-detail');

      const pending = findingsNeedingAttention(report);
      if (pending.length > 0) this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
      for (const finding of pending) this._addFinding(finding, report.firewall);

      const trusted = trustedFindings(report);
      if (trusted.length > 0) this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem('Confiáveis'));
      for (const finding of trusted) this._addFinding(finding, report.firewall);

      this._addHistory(history);
      this._addRefreshAction();
    }

    _addHistory(lines) {
      if (lines.length === 0) return;
      this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
      const item = new PopupMenu.PopupSubMenuMenuItem('Últimas mudanças');
      for (const line of lines) this._addText(line, 'fresta-detail', item.menu);
      this.menu.addMenuItem(item);
    }

    _showError(error) {
      this._lastOutput = null;
      this._showPanel(ERROR_PANEL);
      this.menu.removeAll();
      this._addText('Não foi possível verificar as portas', 'fresta-headline');
      this._addText(error.message, 'fresta-detail');
      this._addRefreshAction();
    }

    _addFinding(finding, firewall) {
      const item = new PopupMenu.PopupSubMenuMenuItem(toTitle(finding));
      for (const detail of toDetails(finding, firewall)) this._addText(detail, 'fresta-detail', item.menu);

      if (finding.trusted) {
        item.menu.addAction('Voltar a alertar', () => this._changeTrust(this._cli.untrust(finding.id)));
        this.menu.addMenuItem(item);
        return;
      }

      if (finding.fix) this._addFix(finding.fix, item.menu);
      item.menu.addAction('Confiar nesta porta', () => this._changeTrust(this._cli.trust(finding.id)));
      this.menu.addMenuItem(item);
    }

    _addFix({ summary, snippet }, menu) {
      this._addText(summary, 'fresta-detail', menu);
      if (!snippet) return;
      this._addText(snippet, 'fresta-snippet', menu);
      menu.addAction('Copiar correção', () => {
        St.Clipboard.get_default().set_text(St.ClipboardType.CLIPBOARD, snippet);
      });
    }

    async _changeTrust(change) {
      try {
        await change;
        await this._refresh();
      } catch (error) {
        if (!this._cli.isCancelled) this._showError(error);
      }
    }

    _addRefreshAction() {
      this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
      this.menu.addAction('Verificar agora', () => this._refresh());
    }

    _addText(text, styleClass, menu = this.menu) {
      const item = new PopupMenu.PopupMenuItem(text, { reactive: false, can_focus: false });
      // Não é clicável, mas é para ser lido: sem isto o tema o deixa apagado.
      item.remove_style_pseudo_class('insensitive');
      item.label.add_style_class_name(styleClass);
      item.label.clutter_text.line_wrap = true;
      item.label.clutter_text.line_wrap_mode = Pango.WrapMode.WORD_CHAR;
      item.label.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
      menu.addMenuItem(item);
    }
  },
);
