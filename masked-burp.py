# -*- coding: utf-8 -*-
#
# Burp Suite extension: Masked (Safe View)
# Author: Kaan Atmaca
#
# Purpose:
#   Adds a "Masked" editor tab to safely view requests/responses
#   with sensitive values redacted. Intended for safe viewing, masking and screenshots.
#
# Notes:
#   - Traffic is NOT modified
#   - Uses Burp native editors (Pretty / Raw / Hex)
#   - Redaction keys are configurable and persisted

from burp import IBurpExtender, ITab, IMessageEditorTabFactory, IMessageEditorTab
from javax.swing import JPanel, JButton, JLabel, JOptionPane, SwingUtilities, BorderFactory, SwingWorker
from java.awt import BorderLayout, GridBagLayout, GridBagConstraints, Insets, Font
from java.util.regex import Pattern

EXT_NAME = "Masked (Safe View)"
SETTING_KEYLIST = "masked.keys"
MASK = "********"

DEFAULT_KEYS = [
    "password", "passwd", "pwd", "passcode", "pin",
    "secret", "client_secret",
    "token", "access_token", "refresh_token",
    "api_key", "apikey",
    "authorization", "cookie"
]

COMMON_EXTRA_KEYS = [
    "session", "sessionid", "sid", "jwt",
    "set-cookie", "csrf", "xsrf",
    "otp", "mfa", "code", "one_time_password"
]


class BurpExtender(IBurpExtender, ITab, IMessageEditorTabFactory):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName(EXT_NAME)

        self._keys = self._load_keys() or list(DEFAULT_KEYS)
        self._compile_patterns()
        self._preview_generation = 0
        self._preview_worker = None

        self._ui = self._build_settings_ui()
        callbacks.addSuiteTab(self)

        callbacks.registerMessageEditorTabFactory(self)

        callbacks.printOutput("Loaded: %s" % EXT_NAME)

    def getTabCaption(self):
        return "Masked"

    def getUiComponent(self):
        return self._ui

    def createNewInstance(self, controller, editable):
        return _MaskedTab(self._callbacks, self._helpers, self)

    def _load_keys(self):
        try:
            saved = self._callbacks.loadExtensionSetting(SETTING_KEYLIST)
            if saved and saved.strip():
                return [line.strip() for line in saved.splitlines() if line.strip()]
        except:
            pass
        return None

    def _save_keys(self):
        try:
            self._callbacks.saveExtensionSetting(SETTING_KEYLIST, "\n".join(self._keys))
        except:
            pass

    def _build_settings_ui(self):
        outer = JPanel(BorderLayout())
        outer.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12))

        header = JPanel(GridBagLayout())
        c = GridBagConstraints()
        c.gridx = 0
        c.gridy = 0
        c.anchor = GridBagConstraints.WEST
        c.insets = Insets(0, 0, 6, 0)

        title = JLabel("Masked - Safe View (does not modify traffic)")
        title.setFont(title.getFont().deriveFont(Font.BOLD, 16.0))
        header.add(title, c)

        c.gridy = 1
        c.insets = Insets(0, 0, 10, 0)
        subtitle = JLabel("Edit keys (one per line). Use the 'Masked' tab in Repeater/Proxy.")
        header.add(subtitle, c)

        outer.add(header, BorderLayout.NORTH)

        center = JPanel(GridBagLayout())
        gc = GridBagConstraints()
        gc.gridx = 0
        gc.gridy = 0
        gc.weightx = 1.0
        gc.weighty = 0.40
        gc.fill = GridBagConstraints.BOTH
        gc.insets = Insets(0, 0, 10, 0)

        self._keysEditor = self._callbacks.createTextEditor()
        self._keysEditor.setEditable(True)
        self._keysEditor.setText(self._helpers.stringToBytes("\n".join(self._keys)))

        keysPanel = JPanel(BorderLayout())
        keysPanel.setBorder(BorderFactory.createTitledBorder("Keys to redact (one per line)"))
        keysPanel.add(self._keysEditor.getComponent(), BorderLayout.CENTER)
        center.add(keysPanel, gc)

        gc.gridy = 1
        gc.weighty = 0.60
        gc.insets = Insets(0, 0, 0, 0)

        previewWrap = JPanel(GridBagLayout())
        pc = GridBagConstraints()
        pc.gridx = 0
        pc.gridy = 0
        pc.weightx = 1.0
        pc.weighty = 0.5
        pc.fill = GridBagConstraints.BOTH
        pc.insets = Insets(0, 0, 10, 0)

        self._previewIn = self._callbacks.createTextEditor()
        self._previewIn.setEditable(True)
        self._previewIn.setText(self._helpers.stringToBytes(
            "Paste a sample request/response here to test masking.\n\n"
            "password=abcd1234\npassword : password12345\n"
            "Authorization: Bearer abc.def.ghi\n"
        ))

        inPanel = JPanel(BorderLayout())
        inPanel.setBorder(BorderFactory.createTitledBorder("Preview input (paste sample request/response)"))
        inPanel.add(self._previewIn.getComponent(), BorderLayout.CENTER)
        previewWrap.add(inPanel, pc)

        pc.gridy = 1
        pc.weighty = 0.5
        pc.insets = Insets(0, 0, 0, 0)

        self._previewOut = self._callbacks.createTextEditor()
        self._previewOut.setEditable(False)

        outPanel = JPanel(BorderLayout())
        outPanel.setBorder(BorderFactory.createTitledBorder("Preview output (masked)"))
        outPanel.add(self._previewOut.getComponent(), BorderLayout.CENTER)
        previewWrap.add(outPanel, pc)

        center.add(previewWrap, gc)
        outer.add(center, BorderLayout.CENTER)

        bottom = JPanel(GridBagLayout())
        bc = GridBagConstraints()
        bc.gridx = 0
        bc.gridy = 0
        bc.anchor = GridBagConstraints.WEST
        bc.insets = Insets(8, 0, 0, 8)

        apply_btn = JButton("Apply", actionPerformed=self._on_apply)
        reset_btn = JButton("Reset defaults", actionPerformed=self._on_reset)
        add_common_btn = JButton("Add common keys", actionPerformed=self._on_add_common)
        self._preview_button = JButton("Update preview", actionPerformed=self._on_preview)

        bottom.add(apply_btn, bc); bc.gridx += 1
        bottom.add(reset_btn, bc); bc.gridx += 1
        bottom.add(add_common_btn, bc); bc.gridx += 1
        bottom.add(self._preview_button, bc)

        bc.gridx = 0
        bc.gridy = 1
        bc.gridwidth = 4
        bc.insets = Insets(10, 0, 0, 0)
        self._status = JLabel("")
        self._refresh_status()
        bottom.add(self._status, bc)

        outer.add(bottom, BorderLayout.SOUTH)

        self._on_preview(None)
        return outer

    def _refresh_status(self):
        self._status.setText("Active keys: %d   |   Mask string: %s   |   Editor tab name: Masked" %
                             (len(self._keys), MASK))

    def _get_keys_from_editor(self):
        raw_bytes = self._keysEditor.getText()
        raw = self._helpers.bytesToString(raw_bytes) if raw_bytes else ""
        keys = []
        seen = set()
        for line in raw.splitlines():
            s = line.strip()
            if not s:
                continue
            low = s.lower()
            if low in seen:
                continue
            seen.add(low)
            keys.append(s)
        return keys

    def _on_apply(self, event):
        keys = self._get_keys_from_editor()
        if not keys:
            JOptionPane.showMessageDialog(self._ui, "Please enter at least one key.")
            return

        self._keys = keys
        self._compile_patterns()
        self._save_keys()
        self._refresh_status()
        self._on_preview(None)

        JOptionPane.showMessageDialog(self._ui, "Applied. Use the 'Masked' tab in Repeater/Proxy for safe view.")
        self._repaint_burp()

    def _on_reset(self, event):
        self._keys = list(DEFAULT_KEYS)
        self._keysEditor.setText(self._helpers.stringToBytes("\n".join(self._keys)))
        self._compile_patterns()
        self._save_keys()
        self._refresh_status()
        self._on_preview(None)
        JOptionPane.showMessageDialog(self._ui, "Reset to defaults and applied.")
        self._repaint_burp()

    def _on_add_common(self, event):
        current = set([k.lower() for k in self._get_keys_from_editor()])
        keys = self._get_keys_from_editor()
        added = 0
        for k in COMMON_EXTRA_KEYS:
            if k.lower() not in current:
                keys.append(k)
                current.add(k.lower())
                added += 1

        self._keysEditor.setText(self._helpers.stringToBytes("\n".join(keys)))
        JOptionPane.showMessageDialog(self._ui, "Added %d common keys. Click Apply to activate." % added)

    def _on_preview(self, event):
        # Read Swing editor contents on the EDT. The expensive masking work is
        # performed by SwingWorker in the background.
        in_bytes = self._previewIn.getText()
        in_s = self._helpers.bytesToString(in_bytes) if in_bytes else ""
        patterns = self._get_pattern_snapshot()

        # Invalidate any earlier preview so that an older, slower job cannot
        # overwrite the result of a more recent click or Apply/Reset action.
        self._preview_generation += 1
        generation = self._preview_generation

        previous_worker = self._preview_worker
        if previous_worker is not None:
            try:
                previous_worker.cancel(True)
            except:
                pass

        self._preview_button.setEnabled(False)
        self._status.setText("Updating preview in background...")

        worker = _PreviewWorker(self, in_s, patterns, generation)
        self._preview_worker = worker
        try:
            worker.execute()
        except Exception as e:
            if generation == self._preview_generation:
                self._preview_worker = None
                self._preview_button.setEnabled(True)
                self._refresh_status()
            self._callbacks.printError("Masked preview could not be started: %s" % e)

    def _repaint_burp(self):
        try:
            w = SwingUtilities.getWindowAncestor(self._ui)
            if w:
                w.repaint()
        except:
            pass

    def _compile_patterns(self):
        keys_alt = "|".join([Pattern.quote(k) for k in self._keys])

        self._re_kv = Pattern.compile(r"(?i)\b(" + keys_alt + r")\b\s*(=|:)\s*([^\s&\r\n]+)")

        self._re_json_dq = Pattern.compile(r'(?i)"(' + keys_alt + r')"\s*:\s*"([^"]*)"')
        self._re_json_sq = Pattern.compile(r"(?i)'(" + keys_alt + r")'\s*:\s*'([^']*)'")

        self._re_auth = Pattern.compile(r"(?im)^Authorization\s*:\s*([^\r\n]+)$")
        self._re_cookie = Pattern.compile(r"(?im)^Cookie\s*:\s*([^\r\n]+)$")

    def _get_pattern_snapshot(self):
        return (
            self._re_kv,
            self._re_json_dq,
            self._re_json_sq,
            self._re_auth,
            self._re_cookie,
            frozenset([k.lower() for k in self._keys])
        )

    def redact_string(self, s):
        return self._redact_string_with_patterns(s, self._get_pattern_snapshot())

    def _redact_string_with_patterns(self, s, patterns):
        re_kv, re_json_dq, re_json_sq, re_auth, re_cookie, lower_keys = patterns

        s = self._replace_group(s, re_kv, 3, MASK)
        s = self._replace_group(s, re_json_dq, 2, MASK)
        s = self._replace_group(s, re_json_sq, 2, MASK)

        if "authorization" in lower_keys:
            s = self._replace_group(s, re_auth, 1, MASK)
        if "cookie" in lower_keys:
            s = self._replace_group(s, re_cookie, 1, MASK)

        return s

    def _replace_group(self, s, pat, group_index, mask):
        m = pat.matcher(s)
        out = []
        last = 0
        while m.find():
            out.append(s[last:m.start(group_index)])
            out.append(mask)
            last = m.end(group_index)
        out.append(s[last:])
        return "".join(out)


class _PreviewWorker(SwingWorker):
    """Masks preview text off the EDT and publishes the result on the EDT."""

    def __init__(self, extender, input_text, patterns, generation):
        SwingWorker.__init__(self)
        self._extender = extender
        self._input_text = input_text
        self._patterns = patterns
        self._generation = generation

    def doInBackground(self):
        return self._extender._redact_string_with_patterns(
            self._input_text, self._patterns
        )

    def done(self):
        if self._generation != self._extender._preview_generation:
            return

        try:
            masked_text = self.get()
            masked_bytes = self._extender._helpers.stringToBytes(masked_text)
            self._extender._previewOut.setText(masked_bytes)
            self._extender._refresh_status()
        except Exception as e:
            self._extender._callbacks.printError(
                "Masked preview failed: %s" % e
            )
            self._extender._status.setText(
                "Preview failed. See the Extender output for details."
            )
        finally:
            if self._generation == self._extender._preview_generation:
                self._extender._preview_worker = None
                self._extender._preview_button.setEnabled(True)


class _MaskedTab(IMessageEditorTab):

    def __init__(self, callbacks, helpers, extender):
        self._callbacks = callbacks
        self._helpers = helpers
        self._extender = extender

        self._editor = callbacks.createMessageEditor(None, False)
        self._current = None

    def getTabCaption(self):
        return "Masked"

    def getUiComponent(self):
        return self._editor.getComponent()

    def isEnabled(self, content, isRequest):
        return content is not None and len(content) > 0

    def setMessage(self, content, isRequest):
        self._current = content
        if content is None:
            self._editor.setMessage(None, isRequest)
            return

        try:
            s = self._helpers.bytesToString(content)
        except:
            s = str(content)

        masked_s = self._extender.redact_string(s)
        masked_bytes = self._helpers.stringToBytes(masked_s)

        self._editor.setMessage(masked_bytes, isRequest)

    def getMessage(self):
        return self._current  

    def isModified(self):
        return False

    def getSelectedData(self):
        return self._editor.getSelectedData()