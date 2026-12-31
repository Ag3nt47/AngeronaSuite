# Interface control reference

This source index lists declared buttons, actions, checkboxes, radio buttons, tabs and menus in every GUI source file. Generated labels and context-dependent controls are identified by their declaration and handler instead of guessing their current contents. Shared builders can create several runtime controls from one declaration.

Declared control sites: **783**.

The linked source gives the exact handler. The master manual explains supported workflows and authority; a visible control does not imply that a provider is configured or that an action is authorized.

## Adaptation workbench

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| AUTO ADAPT… | QPushButton | `AdaptationWorkbench.__init__` | `self._show_auto_adapt` · [src/angerona/gui/adaptation_workbench.py:374](../../src/angerona/gui/adaptation_workbench.py#L374) |
| Overview | Tab | `AdaptationWorkbench.__init__` | [src/angerona/gui/adaptation_workbench.py:411](../../src/angerona/gui/adaptation_workbench.py#L411) |
| Audit + Drift | Tab | `AdaptationWorkbench.__init__` | [src/angerona/gui/adaptation_workbench.py:412](../../src/angerona/gui/adaptation_workbench.py#L412) |
| Exceptions + Feedback | Tab | `AdaptationWorkbench.__init__` | [src/angerona/gui/adaptation_workbench.py:413](../../src/angerona/gui/adaptation_workbench.py#L413) |
| Adapt Host | Tab | `AdaptationWorkbench.__init__` | [src/angerona/gui/adaptation_workbench.py:414](../../src/angerona/gui/adaptation_workbench.py#L414) |
| Sandbox | Tab | `AdaptationWorkbench.__init__` | [src/angerona/gui/adaptation_workbench.py:415](../../src/angerona/gui/adaptation_workbench.py#L415) |
| Automation | Tab | `AdaptationWorkbench.__init__` | [src/angerona/gui/adaptation_workbench.py:416](../../src/angerona/gui/adaptation_workbench.py#L416) |
| Activity | Tab | `AdaptationWorkbench.__init__` | [src/angerona/gui/adaptation_workbench.py:417](../../src/angerona/gui/adaptation_workbench.py#L417) |
| Independent Recovery | Tab | `AdaptationWorkbench.__init__` | [src/angerona/gui/adaptation_workbench.py:422](../../src/angerona/gui/adaptation_workbench.py#L422) |
| Windows Prevention | Tab | `AdaptationWorkbench.__init__` | [src/angerona/gui/adaptation_workbench.py:425](../../src/angerona/gui/adaptation_workbench.py#L425) |
| Close | QPushButton | `AdaptationWorkbench.__init__` | `self.close` · [src/angerona/gui/adaptation_workbench.py:434](../../src/angerona/gui/adaptation_workbench.py#L434) |
| Generated label or icon | QAction | `AdaptationWorkbench._action` | `slot` · [src/angerona/gui/adaptation_workbench.py:448](../../src/angerona/gui/adaptation_workbench.py#L448) |
| File | Menu | `AdaptationWorkbench._build_menu` | [src/angerona/gui/adaptation_workbench.py:454](../../src/angerona/gui/adaptation_workbench.py#L454) |
| Audit | Menu | `AdaptationWorkbench._build_menu` | [src/angerona/gui/adaptation_workbench.py:460](../../src/angerona/gui/adaptation_workbench.py#L460) |
| Adapt | Menu | `AdaptationWorkbench._build_menu` | [src/angerona/gui/adaptation_workbench.py:465](../../src/angerona/gui/adaptation_workbench.py#L465) |
| Safety | Menu | `AdaptationWorkbench._build_menu` | [src/angerona/gui/adaptation_workbench.py:474](../../src/angerona/gui/adaptation_workbench.py#L474) |
| Help | Menu | `AdaptationWorkbench._build_menu` | [src/angerona/gui/adaptation_workbench.py:480](../../src/angerona/gui/adaptation_workbench.py#L480) |
| Ask to apply | QCheckBox | `AdaptationWorkbench._show_auto_adapt` | [src/angerona/gui/adaptation_workbench.py:522](../../src/angerona/gui/adaptation_workbench.py#L522) |
| Enroll baseline | QCheckBox | `AdaptationWorkbench._show_auto_adapt` | [src/angerona/gui/adaptation_workbench.py:530](../../src/angerona/gui/adaptation_workbench.py#L530) |
| Cancel | QPushButton | `AdaptationWorkbench._show_auto_adapt` | `dialog.reject` · [src/angerona/gui/adaptation_workbench.py:555](../../src/angerona/gui/adaptation_workbench.py#L555) |
| Prepare automatically | QPushButton | `AdaptationWorkbench._show_auto_adapt` | `dialog.accept` · [src/angerona/gui/adaptation_workbench.py:557](../../src/angerona/gui/adaptation_workbench.py#L557) |
| Choose an adaptation profile… | QPushButton | `AdaptationWorkbench._build_overview_tab` | `self._show_adapt_host` · [src/angerona/gui/adaptation_workbench.py:627](../../src/angerona/gui/adaptation_workbench.py#L627) |
| AUTO ADAPT… | QPushButton | `AdaptationWorkbench._build_overview_tab` | `self._show_auto_adapt` · [src/angerona/gui/adaptation_workbench.py:630](../../src/angerona/gui/adaptation_workbench.py#L630) |
| Run safe automatic checkup | QPushButton | `AdaptationWorkbench._build_overview_tab` | `self._run_safe_checkup` · [src/angerona/gui/adaptation_workbench.py:633](../../src/angerona/gui/adaptation_workbench.py#L633) |
| Copy details | QPushButton | `AdaptationWorkbench._show_table_detail` | `lambda: QApplication.clipboard().setText(body.toPlainText())` · [src/angerona/gui/adaptation_workbench.py:755](../../src/angerona/gui/adaptation_workbench.py#L755) |
| Close | QPushButton | `AdaptationWorkbench._show_table_detail` | `dialog.close` · [src/angerona/gui/adaptation_workbench.py:759](../../src/angerona/gui/adaptation_workbench.py#L759) |
| Run deep audit | QPushButton | `AdaptationWorkbench._build_audit_tab` | `self._run_audit` · [src/angerona/gui/adaptation_workbench.py:778](../../src/angerona/gui/adaptation_workbench.py#L778) |
| Save as golden baseline… | QPushButton | `AdaptationWorkbench._build_audit_tab` | `self._save_baseline` · [src/angerona/gui/adaptation_workbench.py:781](../../src/angerona/gui/adaptation_workbench.py#L781) |
| Export JSON… | QPushButton | `AdaptationWorkbench._build_audit_tab` | `self._export_json` · [src/angerona/gui/adaptation_workbench.py:783](../../src/angerona/gui/adaptation_workbench.py#L783) |
| Export CSV… | QPushButton | `AdaptationWorkbench._build_audit_tab` | `self._export_csv` · [src/angerona/gui/adaptation_workbench.py:785](../../src/angerona/gui/adaptation_workbench.py#L785) |
| Pin selected as known-good exception… | QPushButton | `AdaptationWorkbench._build_audit_tab` | `self._pin_exception` · [src/angerona/gui/adaptation_workbench.py:797](../../src/angerona/gui/adaptation_workbench.py#L797) |
| Dismiss false positive + tune score… | QPushButton | `AdaptationWorkbench._build_audit_tab` | `self._dismiss_feedback` · [src/angerona/gui/adaptation_workbench.py:799](../../src/angerona/gui/adaptation_workbench.py#L799) |
| Refresh exceptions | QPushButton | `AdaptationWorkbench._build_exceptions_tab` | `lambda: self._refresh_exceptions(user_requested=True)` · [src/angerona/gui/adaptation_workbench.py:817](../../src/angerona/gui/adaptation_workbench.py#L817) |
| Remove selected exception | QPushButton | `AdaptationWorkbench._build_exceptions_tab` | `self._remove_exception` · [src/angerona/gui/adaptation_workbench.py:819](../../src/angerona/gui/adaptation_workbench.py#L819) |
| 1. Preview adaptation | QPushButton | `AdaptationWorkbench._build_profiles_tab` | `self._preview_profile` · [src/angerona/gui/adaptation_workbench.py:852](../../src/angerona/gui/adaptation_workbench.py#L852) |
| 2. Test in sandbox | QPushButton | `AdaptationWorkbench._build_profiles_tab` | `self._run_sandbox` · [src/angerona/gui/adaptation_workbench.py:854](../../src/angerona/gui/adaptation_workbench.py#L854) |
| Copy complete review | QPushButton | `AdaptationWorkbench._build_profiles_tab` | `lambda: QApplication.clipboard().setText(self.plan_text.toPlainText() + '\n\n' + json.dumps((self._latest_review or {}).get('simulation') or {}, indent=2, default=str))` · [src/angerona/gui/adaptation_workbench.py:909](../../src/angerona/gui/adaptation_workbench.py#L909) |
| 3. ADAPT HOST with this preview… | QPushButton | `AdaptationWorkbench._build_profiles_tab` | `self._apply_profile` · [src/angerona/gui/adaptation_workbench.py:916](../../src/angerona/gui/adaptation_workbench.py#L916) |
| Refresh | QPushButton | `AdaptationWorkbench._build_profiles_tab` | `lambda: self._refresh_snapshots(user_requested=True)` · [src/angerona/gui/adaptation_workbench.py:934](../../src/angerona/gui/adaptation_workbench.py#L934) |
| Roll back selected snapshot… | QPushButton | `AdaptationWorkbench._build_profiles_tab` | `self._rollback_selected` · [src/angerona/gui/adaptation_workbench.py:936](../../src/angerona/gui/adaptation_workbench.py#L936) |
| Capture immutable host baseline… | QPushButton | `AdaptationWorkbench._build_profiles_tab` | `self._capture_security_baseline` · [src/angerona/gui/adaptation_workbench.py:938](../../src/angerona/gui/adaptation_workbench.py#L938) |
| Restore host baseline… | QPushButton | `AdaptationWorkbench._build_profiles_tab` | `self._restore_security_baseline` · [src/angerona/gui/adaptation_workbench.py:940](../../src/angerona/gui/adaptation_workbench.py#L940) |
| Run no-write simulation | QPushButton | `AdaptationWorkbench._build_sandbox_tab` | `self._run_sandbox` · [src/angerona/gui/adaptation_workbench.py:961](../../src/angerona/gui/adaptation_workbench.py#L961) |
| Monitor configured contexts | QCheckBox | `AdaptationWorkbench._build_automation_tab` | `self._automation_changed` · [src/angerona/gui/adaptation_workbench.py:991](../../src/angerona/gui/adaptation_workbench.py#L991) |
| Unattended apply (unavailable) | QCheckBox | `AdaptationWorkbench._build_automation_tab` | `self._auto_apply_changed` · [src/angerona/gui/adaptation_workbench.py:992](../../src/angerona/gui/adaptation_workbench.py#L992) |
| Evaluate current context now | QPushButton | `AdaptationWorkbench._build_automation_tab` | `self._evaluate_context` · [src/angerona/gui/adaptation_workbench.py:1001](../../src/angerona/gui/adaptation_workbench.py#L1001) |
| Add trigger mapping | QPushButton | `AdaptationWorkbench._build_automation_tab` | `self._add_trigger` · [src/angerona/gui/adaptation_workbench.py:1021](../../src/angerona/gui/adaptation_workbench.py#L1021) |
| Remove selected rule | QPushButton | `AdaptationWorkbench._build_automation_tab` | `self._remove_trigger` · [src/angerona/gui/adaptation_workbench.py:1034](../../src/angerona/gui/adaptation_workbench.py#L1034) |
| Reset circuit breaker… | QPushButton | `AdaptationWorkbench._build_automation_tab` | `self._reset_breaker` · [src/angerona/gui/adaptation_workbench.py:1036](../../src/angerona/gui/adaptation_workbench.py#L1036) |
| Refresh activity | QPushButton | `AdaptationWorkbench._build_activity_tab` | `lambda: self._refresh_activity(user_requested=True)` · [src/angerona/gui/adaptation_workbench.py:1066](../../src/angerona/gui/adaptation_workbench.py#L1066) |
| Copy details | QPushButton | `AdaptationWorkbench._show_notice` | `lambda: QApplication.clipboard().setText(body.toPlainText())` · [src/angerona/gui/adaptation_workbench.py:1146](../../src/angerona/gui/adaptation_workbench.py#L1146) |
| Close | QPushButton | `AdaptationWorkbench._show_notice` | `dialog.close` · [src/angerona/gui/adaptation_workbench.py:1148](../../src/angerona/gui/adaptation_workbench.py#L1148) |
| Approve exact operation | QPushButton | `AdaptationWorkbench._confirm_operation` | [src/angerona/gui/adaptation_workbench.py:1178](../../src/angerona/gui/adaptation_workbench.py#L1178) |
| Cancel | QPushButton | `AdaptationWorkbench._confirm_operation` | [src/angerona/gui/adaptation_workbench.py:1178](../../src/angerona/gui/adaptation_workbench.py#L1178) |

## Aegis path

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Paths | Tab | `AegisPathWidget.__init__` | [src/angerona/gui/aegis_path.py:243](../../src/angerona/gui/aegis_path.py#L243) |
| Targets | Tab | `AegisPathWidget.__init__` | [src/angerona/gui/aegis_path.py:244](../../src/angerona/gui/aegis_path.py#L244) |
| Entry points | Tab | `AegisPathWidget.__init__` | [src/angerona/gui/aegis_path.py:245](../../src/angerona/gui/aegis_path.py#L245) |
| Breakpoints | Tab | `AegisPathWidget.__init__` | [src/angerona/gui/aegis_path.py:246](../../src/angerona/gui/aegis_path.py#L246) |
| What if this breakpoint were applied? | QPushButton | `AegisPathWidget.__init__` | `self._run_what_if` · [src/angerona/gui/aegis_path.py:266](../../src/angerona/gui/aegis_path.py#L266) |

## Ai consult dialog

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Review edits | QPushButton | `AIConsultDialog.__init__` | `self._review_edits` · [src/angerona/gui/ai_consult_dialog.py:116](../../src/angerona/gui/ai_consult_dialog.py#L116) |
| Send reviewed request | QPushButton | `AIConsultDialog.__init__` | `self._send_reviewed` · [src/angerona/gui/ai_consult_dialog.py:118](../../src/angerona/gui/ai_consult_dialog.py#L118) |
| Preview follow-up | QPushButton | `AIConsultDialog.__init__` | `self._send_followup` · [src/angerona/gui/ai_consult_dialog.py:134](../../src/angerona/gui/ai_consult_dialog.py#L134) |
| Review original request | QPushButton | `AIConsultDialog.__init__` | `self._start` · [src/angerona/gui/ai_consult_dialog.py:141](../../src/angerona/gui/ai_consult_dialog.py#L141) |
| Ask AI | QPushButton | `AIConsultDialog.__init__` | `self._reveal_prompt` · [src/angerona/gui/ai_consult_dialog.py:142](../../src/angerona/gui/ai_consult_dialog.py#L142) |
| Save to computer… | QPushButton | `AIConsultDialog.__init__` | `self._save` · [src/angerona/gui/ai_consult_dialog.py:143](../../src/angerona/gui/ai_consult_dialog.py#L143) |
| Discard | QPushButton | `AIConsultDialog.__init__` | `self.close` · [src/angerona/gui/ai_consult_dialog.py:144](../../src/angerona/gui/ai_consult_dialog.py#L144) |

## Alert preview

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Open | QPushButton | `AlertPreview.__init__` | `lambda _checked=False: self.open_requested.emit()` · [src/angerona/gui/alert_preview.py:34](../../src/angerona/gui/alert_preview.py#L34) |

## Analysis lab

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Set up Lab emulator… | QPushButton | `AnalysisLabPanel.__init__` | `self._setup` · [src/angerona/gui/analysis_lab.py:60](../../src/angerona/gui/analysis_lab.py#L60) |
| Prepare runtime | QPushButton | `AnalysisLabPanel.__init__` | `self._prepare` · [src/angerona/gui/analysis_lab.py:61](../../src/angerona/gui/analysis_lab.py#L61) |
| Check readiness | QPushButton | `AnalysisLabPanel.__init__` | `self._check` · [src/angerona/gui/analysis_lab.py:62](../../src/angerona/gui/analysis_lab.py#L62) |
| Clear interrupted jobs | QPushButton | `AnalysisLabPanel.__init__` | `self._cleanup` · [src/angerona/gui/analysis_lab.py:63](../../src/angerona/gui/analysis_lab.py#L63) |
| Browse… | QPushButton | `AnalysisLabPanel.__init__` | `self._browse` · [src/angerona/gui/analysis_lab.py:80](../../src/angerona/gui/analysis_lab.py#L80) |
| Run analysis | QPushButton | `AnalysisLabPanel.__init__` | `self._run` · [src/angerona/gui/analysis_lab.py:88](../../src/angerona/gui/analysis_lab.py#L88) |
| Cancel analysis | QPushButton | `AnalysisLabPanel.__init__` | `self.cancel_pending` · [src/angerona/gui/analysis_lab.py:89](../../src/angerona/gui/analysis_lab.py#L89) |
| Export report… | QPushButton | `AnalysisLabPanel.__init__` | `self._export` · [src/angerona/gui/analysis_lab.py:90](../../src/angerona/gui/analysis_lab.py#L90) |

## Analysis qemu setup

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Download and configure the optional Lab emulator | QPushButton | `QEMUSetupDialog.__init__` | `self._install` · [src/angerona/gui/analysis_qemu_setup.py:52](../../src/angerona/gui/analysis_qemu_setup.py#L52) |
| Separate VMware setup (not required for this Lab)… | QPushButton | `QEMUSetupDialog.__init__` | `self._vmware` · [src/angerona/gui/analysis_qemu_setup.py:57](../../src/angerona/gui/analysis_qemu_setup.py#L57) |
| Skip / close | QPushButton | `QEMUSetupDialog.__init__` | `self.reject` · [src/angerona/gui/analysis_qemu_setup.py:66](../../src/angerona/gui/analysis_qemu_setup.py#L66) |

## Analysis vmware setup

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Open official Broadcom download portal | QPushButton | `VMwareSetupDialog.__init__` | `lambda: QDesktopServices.openUrl(QUrl(setup.DOWNLOAD_URL))` · [src/angerona/gui/analysis_vmware_setup.py:45](../../src/angerona/gui/analysis_vmware_setup.py#L45) |
| Official download instructions | QPushButton | `VMwareSetupDialog.__init__` | `lambda: QDesktopServices.openUrl(QUrl(setup.DOWNLOAD_HELP_URL))` · [src/angerona/gui/analysis_vmware_setup.py:46](../../src/angerona/gui/analysis_vmware_setup.py#L46) |
| Choose and install downloaded VMware… | QPushButton | `VMwareSetupDialog.__init__` | `self._install` · [src/angerona/gui/analysis_vmware_setup.py:47](../../src/angerona/gui/analysis_vmware_setup.py#L47) |
| Configure installed VMware service… | QPushButton | `VMwareSetupDialog.__init__` | `self._configure` · [src/angerona/gui/analysis_vmware_setup.py:48](../../src/angerona/gui/analysis_vmware_setup.py#L48) |
| Open Analysis Lab to prepare / check… | QPushButton | `VMwareSetupDialog.__init__` | `self._open_lab` · [src/angerona/gui/analysis_vmware_setup.py:49](../../src/angerona/gui/analysis_vmware_setup.py#L49) |
| Skip / close | QPushButton | `VMwareSetupDialog.__init__` | `self.reject` · [src/angerona/gui/analysis_vmware_setup.py:66](../../src/angerona/gui/analysis_vmware_setup.py#L66) |

## Aria hud

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| 🎙  VOICE & MIC | QPushButton | `AriaHud.__init__` | `lambda _checked=False: self.microphone_requested.emit(self.mic_button)` · [src/angerona/gui/aria_hud.py:264](../../src/angerona/gui/aria_hud.py#L264) |

## Attack heatmap

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Active only | QCheckBox | `AttackHeatmapWindow.__init__` | [src/angerona/gui/attack_heatmap.py:327](../../src/angerona/gui/attack_heatmap.py#L327) |
| Explain posture | QPushButton | `AttackHeatmapWindow.__init__` | `self._explain_posture` · [src/angerona/gui/attack_heatmap.py:331](../../src/angerona/gui/attack_heatmap.py#L331) |
| Export to Navigator | QPushButton | `AttackHeatmapWindow.__init__` | `self._export_navigator` · [src/angerona/gui/attack_heatmap.py:337](../../src/angerona/gui/attack_heatmap.py#L337) |
| Reset counts | QPushButton | `AttackHeatmapWindow.__init__` | `self._reset` · [src/angerona/gui/attack_heatmap.py:346](../../src/angerona/gui/attack_heatmap.py#L346) |
| 🔥  Live Heat | Tab | `AttackHeatmapWindow.__init__` | [src/angerona/gui/attack_heatmap.py:391](../../src/angerona/gui/attack_heatmap.py#L391) |
| 🛡  Coverage | Tab | `AttackHeatmapWindow.__init__` | [src/angerona/gui/attack_heatmap.py:392](../../src/angerona/gui/attack_heatmap.py#L392) |
| 📊  Top Techniques | Tab | `AttackHeatmapWindow.__init__` | [src/angerona/gui/attack_heatmap.py:393](../../src/angerona/gui/attack_heatmap.py#L393) |
| Close | QPushButton | `AttackHeatmapWindow._show_posture` | `self._posture_dlg.close` · [src/angerona/gui/attack_heatmap.py:813](../../src/angerona/gui/attack_heatmap.py#L813) |

## Blood indicator

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Use experimental Blood | QAction | `BloodIndicator.__init__` | `self._toggle_engine` · [src/angerona/gui/blood_indicator.py:31](../../src/angerona/gui/blood_indicator.py#L31) |

## Breach display

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Generated label or icon | QPushButton | `_CaseGuide.__init__` | `lambda _checked=False, selected=route: self.navigate.emit(selected)` · [src/angerona/gui/breach_display.py:678](../../src/angerona/gui/breach_display.py#L678) |
| Generated label or icon | QToolButton | `AfterActionReportDialog.__init__` | `self._show_technical_details` · [src/angerona/gui/breach_display.py:746](../../src/angerona/gui/breach_display.py#L746) |
| Generated label or icon | QPushButton | `AfterActionReportDialog.__init__` | `self.show_investigation`, `self.show_trace`, `lambda _checked=False, selected=action: self.action_requested.emit(selected)` · [src/angerona/gui/breach_display.py:775](../../src/angerona/gui/breach_display.py#L775) |
| Copy complete JSON | QPushButton | `AfterActionReportDialog.__init__` | `self.copy_complete_report` · [src/angerona/gui/breach_display.py:793](../../src/angerona/gui/breach_display.py#L793) |
| Export complete JSON… | QPushButton | `AfterActionReportDialog.__init__` | `self.export_complete_report` · [src/angerona/gui/breach_display.py:796](../../src/angerona/gui/breach_display.py#L796) |
| Startup entries | QPushButton | `AfterActionReportDialog.attach_guide` | `lambda: self.show_section('startup')` · [src/angerona/gui/breach_display.py:946](../../src/angerona/gui/breach_display.py#L946) |
| Technical JSON | QPushButton | `AfterActionReportDialog.attach_guide` | `lambda: self.show_section('json')` · [src/angerona/gui/breach_display.py:948](../../src/angerona/gui/breach_display.py#L948) |
| Timeline | QPushButton | `BreachDisplayBridge.open_history` | `lambda: dialog.show_section('timeline')` · [src/angerona/gui/breach_display.py:1327](../../src/angerona/gui/breach_display.py#L1327) |

## Community tools

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Install selected | QPushButton | `CommunityToolsPanel.__init__` | `self._install` · [src/angerona/gui/community_tools.py:108](../../src/angerona/gui/community_tools.py#L108) |
| Uninstall | QPushButton | `CommunityToolsPanel.__init__` | `lambda: self._action('uninstall')` · [src/angerona/gui/community_tools.py:109](../../src/angerona/gui/community_tools.py#L109) |
| Run self-check | QPushButton | `CommunityToolsPanel.__init__` | `lambda: self._action('self_check')` · [src/angerona/gui/community_tools.py:110](../../src/angerona/gui/community_tools.py#L110) |
| Refresh | QPushButton | `CommunityToolsPanel.__init__` | `self.refresh` · [src/angerona/gui/community_tools.py:111](../../src/angerona/gui/community_tools.py#L111) |
| Create editable copy | QPushButton | `CommunityToolsPanel.__init__` | `lambda: self._action('create_sandbox')` · [src/angerona/gui/community_tools.py:112](../../src/angerona/gui/community_tools.py#L112) |
| Open upstream | QPushButton | `CommunityToolsPanel.__init__` | `self._open_upstream` · [src/angerona/gui/community_tools.py:123](../../src/angerona/gui/community_tools.py#L123) |
| Credits / licenses | QPushButton | `CommunityToolsPanel.__init__` | `self._show_credits` · [src/angerona/gui/community_tools.py:124](../../src/angerona/gui/community_tools.py#L124) |
| Source Library | QPushButton | `CommunityToolsPanel.__init__` | `lambda: self._open_source_review() if callable(self._open_source_review) else None` · [src/angerona/gui/community_tools.py:125](../../src/angerona/gui/community_tools.py#L125) |
| Overview / actions | Tab | `CommunityToolsPanel.__init__` | [src/angerona/gui/community_tools.py:146](../../src/angerona/gui/community_tools.py#L146) |
| Save copy | QPushButton | `CommunityToolsPanel.__init__` | `self._save` · [src/angerona/gui/community_tools.py:166](../../src/angerona/gui/community_tools.py#L166) |
| Show diff | QPushButton | `CommunityToolsPanel.__init__` | `lambda: self._sandbox_action('sandbox_diff')` · [src/angerona/gui/community_tools.py:167](../../src/angerona/gui/community_tools.py#L167) |
| Revert selected copy | QPushButton | `CommunityToolsPanel.__init__` | `lambda: self._sandbox_action('sandbox_revert')` · [src/angerona/gui/community_tools.py:168](../../src/angerona/gui/community_tools.py#L168) |
| Validate / analyze data | QPushButton | `CommunityToolsPanel.__init__` | `lambda: self._sandbox_action('sandbox_analysis')` · [src/angerona/gui/community_tools.py:169](../../src/angerona/gui/community_tools.py#L169) |
| Editable sandbox | Tab | `CommunityToolsPanel.__init__` | [src/angerona/gui/community_tools.py:173](../../src/angerona/gui/community_tools.py#L173) |
| Credits / licenses | Tab | `CommunityToolsPanel.__init__` | [src/angerona/gui/community_tools.py:176](../../src/angerona/gui/community_tools.py#L176) |
| VM analysis | Tab | `CommunityToolsPanel.__init__` | [src/angerona/gui/community_tools.py:179](../../src/angerona/gui/community_tools.py#L179) |
| Cancel this tool's action | QPushButton | `CommunityToolsPanel.__init__` | `self.cancel_selected` · [src/angerona/gui/community_tools.py:187](../../src/angerona/gui/community_tools.py#L187) |

## Component heartbeat

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Generated label or icon | QToolButton | `ComponentHeartbeatStrip.__init__` | `self.signing_settings_requested.emit` · [src/angerona/gui/component_heartbeat.py:224](../../src/angerona/gui/component_heartbeat.py#L224) |

## Consilium bridge

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Start pairing | QPushButton | `ConsiliumDialog.__init__` | `self.pair` · [src/angerona/gui/consilium_bridge.py:329](../../src/angerona/gui/consilium_bridge.py#L329) |
| Disconnect | QPushButton | `ConsiliumDialog.__init__` | `self.revoke` · [src/angerona/gui/consilium_bridge.py:330](../../src/angerona/gui/consilium_bridge.py#L330) |

## Context info

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Check Syntax | QPushButton | `SourceSandboxDialog.__init__` | `self._check_syntax` · [src/angerona/gui/context_info.py:118](../../src/angerona/gui/context_info.py#L118) |
| Save Sandbox Copy | QPushButton | `SourceSandboxDialog.__init__` | `self._save` · [src/angerona/gui/context_info.py:119](../../src/angerona/gui/context_info.py#L119) |
| Reset Current Copy | QPushButton | `SourceSandboxDialog.__init__` | `self._reset_current` · [src/angerona/gui/context_info.py:120](../../src/angerona/gui/context_info.py#L120) |
| Reset All Sandbox Changes | QPushButton | `SourceSandboxDialog.__init__` | `self._reset_all` · [src/angerona/gui/context_info.py:121](../../src/angerona/gui/context_info.py#L121) |
| Close | QPushButton | `SourceSandboxDialog.__init__` | `self.close` · [src/angerona/gui/context_info.py:122](../../src/angerona/gui/context_info.py#L122) |
| Open Code Sandbox | QPushButton | `ContextInfoTab.__init__` | `self._open_sandbox` · [src/angerona/gui/context_info.py:364](../../src/angerona/gui/context_info.py#L364) |
| Reset Sandbox Changes | QPushButton | `ContextInfoTab.__init__` | `self._reset_sandbox` · [src/angerona/gui/context_info.py:365](../../src/angerona/gui/context_info.py#L365) |
| Copy Locations | QPushButton | `ContextInfoTab.__init__` | `self._copy_locations` · [src/angerona/gui/context_info.py:366](../../src/angerona/gui/context_info.py#L366) |
| Info | Tab | `TabbedInfoController.__init__` | [src/angerona/gui/context_info.py:591](../../src/angerona/gui/context_info.py#L591) |

## Curated tools

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Generated label or icon | QPushButton | `_ScanObservedText.__init__` | `self._copy_text` · [src/angerona/gui/curated_tools.py:188](../../src/angerona/gui/curated_tools.py#L188) |
| Review scanner storage… | QPushButton | `CuratedToolsController.show_after_action` | `self.show_storage_review` · [src/angerona/gui/curated_tools.py:1378](../../src/angerona/gui/curated_tools.py#L1378) |
| Previous page | QPushButton | `ScannerStorageDialog.__init__` | `lambda: self._review_page(self._page - 1)` · [src/angerona/gui/curated_tools.py:1650](../../src/angerona/gui/curated_tools.py#L1650) |
| Next page | QPushButton | `ScannerStorageDialog.__init__` | `lambda: self._review_page(self._page + 1)` · [src/angerona/gui/curated_tools.py:1651](../../src/angerona/gui/curated_tools.py#L1651) |
| Refresh storage review | QPushButton | `ScannerStorageDialog.__init__` | `lambda: self._review_page(self._page)` · [src/angerona/gui/curated_tools.py:1663](../../src/angerona/gui/curated_tools.py#L1663) |
| Export selected report… | QPushButton | `ScannerStorageDialog.__init__` | `self._export` · [src/angerona/gui/curated_tools.py:1664](../../src/angerona/gui/curated_tools.py#L1664) |
| Delete selected report… | QPushButton | `ScannerStorageDialog.__init__` | `self._confirm_delete` · [src/angerona/gui/curated_tools.py:1665](../../src/angerona/gui/curated_tools.py#L1665) |
| Allow one extra report next scan… | QPushButton | `ScannerStorageDialog.__init__` | `self._confirm_extra_report` · [src/angerona/gui/curated_tools.py:1666](../../src/angerona/gui/curated_tools.py#L1666) |
| Close · keep evidence | QPushButton | `ScannerStorageDialog.__init__` | `self.close` · [src/angerona/gui/curated_tools.py:1667](../../src/angerona/gui/curated_tools.py#L1667) |
| Generated label or icon | QCheckBox | `CuratedToolsSettings.__init__` | [src/angerona/gui/curated_tools.py:1845](../../src/angerona/gui/curated_tools.py#L1845) |
| Generated label or icon | QCheckBox | `CuratedToolsSettings.__init__` | [src/angerona/gui/curated_tools.py:1852](../../src/angerona/gui/curated_tools.py#L1852) |
| Save tool settings | QPushButton | `CuratedToolsSettings.__init__` | `self._save` · [src/angerona/gui/curated_tools.py:1885](../../src/angerona/gui/curated_tools.py#L1885) |
| Delete scanner reports… | QPushButton | `CuratedToolsSettings.__init__` | `self._clear_reports` · [src/angerona/gui/curated_tools.py:1892](../../src/angerona/gui/curated_tools.py#L1892) |
| Review / export retained reports… | QPushButton | `CuratedToolsSettings.__init__` | `controller.show_storage_review` · [src/angerona/gui/curated_tools.py:1896](../../src/angerona/gui/curated_tools.py#L1896) |
| Choose evidence folder… | QPushButton | `SpywareScanControls.__init__` | `self._choose_scope_folder` · [src/angerona/gui/curated_tools.py:2103](../../src/angerona/gui/curated_tools.py#L2103) |
| Native SpywareGuard | QCheckBox | `SpywareScanControls.__init__` | `self._update_setup_summary` · [src/angerona/gui/curated_tools.py:2114](../../src/angerona/gui/curated_tools.py#L2114) |
| Zero-Breach Toolkit | QCheckBox | `SpywareScanControls.__init__` | `self._update_setup_summary` · [src/angerona/gui/curated_tools.py:2116](../../src/angerona/gui/curated_tools.py#L2116) |
| Run once a day | QCheckBox | `SpywareScanControls.__init__` | [src/angerona/gui/curated_tools.py:2158](../../src/angerona/gui/curated_tools.py#L2158) |
| Save automatic scan settings | QPushButton | `SpywareScanControls.__init__` | `lambda: self.controller.save_options({'spyware_scan_auto_enabled': self.auto_scan_enabled.isChecked(), 'spyware_scan_auto_scope': self.auto_scan_scope.currentData()})` · [src/angerona/gui/curated_tools.py:2165](../../src/angerona/gui/curated_tools.py#L2165) |
| Stop scan | QPushButton | `SpywareScanControls.__init__` | `self.controller.cancel` · [src/angerona/gui/curated_tools.py:2194](../../src/angerona/gui/curated_tools.py#L2194) |
| Review scanner storage… | QPushButton | `SpywareScanControls.__init__` | `lambda: getattr(self.controller, 'show_storage_review', lambda: None)()` · [src/angerona/gui/curated_tools.py:2244](../../src/angerona/gui/curated_tools.py#L2244) |
| Install / repair | QPushButton | `CuratedScannerWidget.__init__` | `self.controller.prepare` · [src/angerona/gui/curated_tools.py:2868](../../src/angerona/gui/curated_tools.py#L2868) |
| Run Zero-Breach | QPushButton | `CuratedScannerWidget.__init__` | `lambda: self._scan()` · [src/angerona/gui/curated_tools.py:2869](../../src/angerona/gui/curated_tools.py#L2869) |
| Spyware Scan | QPushButton | `CuratedScannerWidget.__init__` | `lambda: self._scan(priority=True)` · [src/angerona/gui/curated_tools.py:2871](../../src/angerona/gui/curated_tools.py#L2871) |
| Stop scan | QPushButton | `CuratedScannerWidget.__init__` | `self.controller.cancel` · [src/angerona/gui/curated_tools.py:2874](../../src/angerona/gui/curated_tools.py#L2874) |
| Credits | QPushButton | `CuratedScannerWidget.__init__` | `self._request_credits` · [src/angerona/gui/curated_tools.py:2875](../../src/angerona/gui/curated_tools.py#L2875) |
| Generated label | Tab | `CuratedScannerWidget.__init__` | [src/angerona/gui/curated_tools.py:2888](../../src/angerona/gui/curated_tools.py#L2888) |
| Generated label or icon | QToolButton | `CuratedScannerWidget.__init__` | `self._toggle_options` · [src/angerona/gui/curated_tools.py:2916](../../src/angerona/gui/curated_tools.py#L2916) |
| Choose folder… | QPushButton | `CuratedScannerWidget.__init__` | `lambda: self._choose(True)` · [src/angerona/gui/curated_tools.py:2946](../../src/angerona/gui/curated_tools.py#L2946) |
| Choose file… | QPushButton | `CuratedScannerWidget.__init__` | `lambda: self._choose(False)` · [src/angerona/gui/curated_tools.py:2947](../../src/angerona/gui/curated_tools.py#L2947) |
| Indicator file… | QPushButton | `CuratedScannerWidget.__init__` | `self._choose_iocs` · [src/angerona/gui/curated_tools.py:2948](../../src/angerona/gui/curated_tools.py#L2948) |
| Quick scan (records skipped hashing) | QCheckBox | `CuratedScannerWidget.__init__` | [src/angerona/gui/curated_tools.py:2956](../../src/angerona/gui/curated_tools.py#L2956) |
| Preview scope without claiming a completed scan | QCheckBox | `CuratedScannerWidget.__init__` | [src/angerona/gui/curated_tools.py:2957](../../src/angerona/gui/curated_tools.py#L2957) |
| Include existing Windows event records | QCheckBox | `CuratedScannerWidget.__init__` | [src/angerona/gui/curated_tools.py:2958](../../src/angerona/gui/curated_tools.py#L2958) |
| Verify / self-test | QPushButton | `CuratedScannerWidget.__init__` | `self.controller.self_test` · [src/angerona/gui/curated_tools.py:2975](../../src/angerona/gui/curated_tools.py#L2975) |
| Settings | QPushButton | `CuratedScannerWidget.__init__` | `self._show_settings` · [src/angerona/gui/curated_tools.py:2976](../../src/angerona/gui/curated_tools.py#L2976) |
| Analysis / sandbox | QPushButton | `CuratedScannerWidget.__init__` | `self.analysis_requested.emit` · [src/angerona/gui/curated_tools.py:2977](../../src/angerona/gui/curated_tools.py#L2977) |
| Advanced toolkit options… | QPushButton | `CuratedScannerWidget.__init__` | `self._show_advanced` · [src/angerona/gui/curated_tools.py:2978](../../src/angerona/gui/curated_tools.py#L2978) |
| Revert | QPushButton | `CuratedScannerWidget.__init__` | `self._revert` · [src/angerona/gui/curated_tools.py:2979](../../src/angerona/gui/curated_tools.py#L2979) |
| Project ↗ | QPushButton | `CuratedScannerWidget.__init__` | `lambda: _open_link(_PROJECT)` · [src/angerona/gui/curated_tools.py:2980](../../src/angerona/gui/curated_tools.py#L2980) |
| Generated label | Tab | `CuratedScannerWidget.__init__` | [src/angerona/gui/curated_tools.py:3012](../../src/angerona/gui/curated_tools.py#L3012) |
| Investigate | QPushButton | `CuratedScannerWidget.__init__` | `self._investigate` · [src/angerona/gui/curated_tools.py:3017](../../src/angerona/gui/curated_tools.py#L3017) |
| Trace evidence | QPushButton | `CuratedScannerWidget.__init__` | `lambda: self._investigate(trace=True)` · [src/angerona/gui/curated_tools.py:3019](../../src/angerona/gui/curated_tools.py#L3019) |
| Official pinned release / downloads ↗ | QPushButton | `CuratedScannerWidget._show_advanced` | `lambda: _open_link(_RELEASE)` · [src/angerona/gui/curated_tools.py:3256](../../src/angerona/gui/curated_tools.py#L3256) |
| Check advanced adapter status | QPushButton | `CuratedScannerWidget._show_advanced` | `self.controller.open_tool` · [src/angerona/gui/curated_tools.py:3258](../../src/angerona/gui/curated_tools.py#L3258) |
| Open selected link ↗ | QPushButton | `CuratedScannerWidget._show_credits` | `lambda: _open_link(choices.currentData())` · [src/angerona/gui/curated_tools.py:3303](../../src/angerona/gui/curated_tools.py#L3303) |
| Curated scanners | Tab | `GitHubToolsDialog.__init__` | [src/angerona/gui/curated_tools.py:3343](../../src/angerona/gui/curated_tools.py#L3343) |
| Source library & analysis | Tab | `GitHubToolsDialog.__init__` | [src/angerona/gui/curated_tools.py:3353](../../src/angerona/gui/curated_tools.py#L3353) |
| Suggested tools | Tab | `GitHubToolsDialog.__init__` | [src/angerona/gui/curated_tools.py:3367](../../src/angerona/gui/curated_tools.py#L3367) |
| Rules & Playbooks | Tab | `GitHubToolsDialog.__init__` | [src/angerona/gui/curated_tools.py:3371](../../src/angerona/gui/curated_tools.py#L3371) |
| Settings | Tab | `GitHubToolsDialog.__init__` | [src/angerona/gui/curated_tools.py:3376](../../src/angerona/gui/curated_tools.py#L3376) |

## Cve analysis window

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| ↺  Refresh CVEs | QPushButton | `CveAnalysisWindow.__init__` | `self._load_cves` · [src/angerona/gui/cve_analysis_window.py:394](../../src/angerona/gui/cve_analysis_window.py#L394) |
| ⚡  Generate AI Analysis | QPushButton | `CveAnalysisWindow.__init__` | `self._run_ai_analysis` · [src/angerona/gui/cve_analysis_window.py:455](../../src/angerona/gui/cve_analysis_window.py#L455) |
| 🌐  Consult AI | QPushButton | `CveAnalysisWindow.__init__` | `lambda: self._open_online_ai(local_ok=True)` · [src/angerona/gui/cve_analysis_window.py:464](../../src/angerona/gui/cve_analysis_window.py#L464) |
| 💡  AI Proposed Solution | QPushButton | `CveAnalysisWindow.__init__` | `lambda: self._open_online_ai(local_ok=False)` · [src/angerona/gui/cve_analysis_window.py:474](../../src/angerona/gui/cve_analysis_window.py#L474) |

## Dashboard details

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Close | QPushButton | `FuturisticDetailDialog.__init__` | `self.close` · [src/angerona/gui/dashboard_details.py:239](../../src/angerona/gui/dashboard_details.py#L239) |
| Run in dashboard console | QPushButton | `ConsoleDetailDialog.__init__` | `self._run` · [src/angerona/gui/dashboard_details.py:449](../../src/angerona/gui/dashboard_details.py#L449) |
| Ask ARIA | QPushButton | `AriaDetailDialog.__init__` | `self._ask` · [src/angerona/gui/dashboard_details.py:536](../../src/angerona/gui/dashboard_details.py#L536) |
| Voice & microphone settings | QPushButton | `AriaDetailDialog.__init__` | `lambda: self._open_from(voice, owner._open_voice_settings)` · [src/angerona/gui/dashboard_details.py:539](../../src/angerona/gui/dashboard_details.py#L539) |

## Detection forge

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Import verified package… | QPushButton | `DetectionForgeWidget.__init__` | `self._import_package` · [src/angerona/gui/detection_forge.py:591](../../src/angerona/gui/detection_forge.py#L591) |
| Refresh exact gates | QPushButton | `DetectionForgeWidget.__init__` | `self.refresh` · [src/angerona/gui/detection_forge.py:593](../../src/angerona/gui/detection_forge.py#L593) |
| Preview sanitized export | QPushButton | `DetectionForgeWidget.__init__` | `self._show_export` · [src/angerona/gui/detection_forge.py:595](../../src/angerona/gui/detection_forge.py#L595) |
| Generated label | Tab | `DetectionForgeWidget.__init__` | [src/angerona/gui/detection_forge.py:609](../../src/angerona/gui/detection_forge.py#L609) |

## Display recovery

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Retry display | QPushButton | `DisplayRecoveryNotice.__init__` | `lambda: (self.hide(), retry())` · [src/angerona/gui/display_recovery.py:197](../../src/angerona/gui/display_recovery.py#L197) |
| Safe STOP | QPushButton | `DisplayRecoveryNotice.__init__` | `stop` · [src/angerona/gui/display_recovery.py:199](../../src/angerona/gui/display_recovery.py#L199) |
| Close notice | QPushButton | `DisplayRecoveryNotice.__init__` | `self.close` · [src/angerona/gui/display_recovery.py:201](../../src/angerona/gui/display_recovery.py#L201) |

## Engine console

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Start / reconnect | QPushButton | `EngineConsole.__init__` | `lambda: self._submit('connect')` · [src/angerona/gui/engine_console.py:240](../../src/angerona/gui/engine_console.py#L240) |
| Chill mode | QCheckBox | `EngineConsole.__init__` | `lambda checked: self._submit('chill', checked)` · [src/angerona/gui/engine_console.py:243](../../src/angerona/gui/engine_console.py#L243) |
| Stop protection… | QPushButton | `EngineConsole.__init__` | `self._stop_protection` · [src/angerona/gui/engine_console.py:247](../../src/angerona/gui/engine_console.py#L247) |
| Clean old alert files | QCheckBox | `EngineConsole.__init__` | [src/angerona/gui/engine_console.py:253](../../src/angerona/gui/engine_console.py#L253) |
| Save alert limits | QPushButton | `EngineConsole.__init__` | `lambda: self._submit('retention', {'alert_retention_enabled': self.retention_enabled.isChecked(), 'alert_retention_days': self.retention_days.value(), 'alert_retention_max_mib': self.retention_limit.value()})` · [src/angerona/gui/engine_console.py:266](../../src/angerona/gui/engine_console.py#L266) |
| Generated label or icon | QPushButton | `EngineConsole.__init__` | `lambda _checked=False, op=operation: self._module_command(op)` · [src/angerona/gui/engine_console.py:288](../../src/angerona/gui/engine_console.py#L288) |

## Fleet center

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Refresh local evidence | QPushButton | `FleetCenterWidget.__init__` | `self.refresh` · [src/angerona/gui/fleet_center.py:75](../../src/angerona/gui/fleet_center.py#L75) |
| Preview rollback plan | QPushButton | `FleetCenterWidget.__init__` | `self._preview_rollback` · [src/angerona/gui/fleet_center.py:78](../../src/angerona/gui/fleet_center.py#L78) |
| Device health | Tab | `FleetCenterWidget.__init__` | [src/angerona/gui/fleet_center.py:97](../../src/angerona/gui/fleet_center.py#L97) |
| Policy rollouts | Tab | `FleetCenterWidget.__init__` | [src/angerona/gui/fleet_center.py:106](../../src/angerona/gui/fleet_center.py#L106) |
| Enrollment grants | Tab | `FleetCenterWidget.__init__` | [src/angerona/gui/fleet_center.py:115](../../src/angerona/gui/fleet_center.py#L115) |
| Close | QPushButton | `FleetCenterDialog.__init__` | `self.close` · [src/angerona/gui/fleet_center.py:376](../../src/angerona/gui/fleet_center.py#L376) |

## Flow window

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Host telemetry ▲ | QPushButton | `FlowWindow.__init__` | `self._toggle_tele_panel`, `lambda on: tele_toggle.setText('Host telemetry ▲' if on else 'Host telemetry ▼')` · [src/angerona/gui/flow_window.py:233](../../src/angerona/gui/flow_window.py#L233) |
| SentinelLens | QPushButton | `FlowWindow.__init__` | `self._open_sentinel_lens` · [src/angerona/gui/flow_window.py:239](../../src/angerona/gui/flow_window.py#L239) |
| Fit | QPushButton | `FlowWindow.__init__` | `self._fit_scene` · [src/angerona/gui/flow_window.py:246](../../src/angerona/gui/flow_window.py#L246) |
| Close | QPushButton | `FlowWindow.__init__` | `self.close` · [src/angerona/gui/flow_window.py:248](../../src/angerona/gui/flow_window.py#L248) |

## Github tools

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Source | Tab | `GitHubToolsPanel.__init__` | [src/angerona/gui/github_tools.py:97](../../src/angerona/gui/github_tools.py#L97) |
| Verification | Tab | `GitHubToolsPanel.__init__` | [src/angerona/gui/github_tools.py:100](../../src/angerona/gui/github_tools.py#L100) |
| Analysis Lab | Tab | `GitHubToolsPanel.__init__` | [src/angerona/gui/github_tools.py:103](../../src/angerona/gui/github_tools.py#L103) |
| Resolve revision | QPushButton | `GitHubToolsPanel.__init__` | `self._resolve` · [src/angerona/gui/github_tools.py:111](../../src/angerona/gui/github_tools.py#L111) |
| Import pinned source | QPushButton | `GitHubToolsPanel.__init__` | `self._import` · [src/angerona/gui/github_tools.py:112](../../src/angerona/gui/github_tools.py#L112) |
| Mark reviewed | QPushButton | `GitHubToolsPanel.__init__` | `lambda: self._review('reviewed')` · [src/angerona/gui/github_tools.py:113](../../src/angerona/gui/github_tools.py#L113) |
| Revoke | QPushButton | `GitHubToolsPanel.__init__` | `lambda: self._review('revoked')` · [src/angerona/gui/github_tools.py:114](../../src/angerona/gui/github_tools.py#L114) |
| Cancel | QPushButton | `GitHubToolsPanel.__init__` | `self.cancel_pending` · [src/angerona/gui/github_tools.py:115](../../src/angerona/gui/github_tools.py#L115) |

## Incident timeline page

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| ↻ Refresh | QPushButton | `IncidentTimelineDialog.__init__` | `self._refresh` · [src/angerona/gui/incident_timeline_page.py:51](../../src/angerona/gui/incident_timeline_page.py#L51) |
| ⬇ Export JSON | QPushButton | `IncidentTimelineDialog.__init__` | `self._export` · [src/angerona/gui/incident_timeline_page.py:52](../../src/angerona/gui/incident_timeline_page.py#L52) |
| Close | QPushButton | `IncidentTimelineDialog.__init__` | `self.close` · [src/angerona/gui/incident_timeline_page.py:66](../../src/angerona/gui/incident_timeline_page.py#L66) |

## Installed startup controls

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Check | QPushButton | `InstalledStartupControls.__init__` | `self.request_status` · [src/angerona/gui/installed_startup_controls.py:176](../../src/angerona/gui/installed_startup_controls.py#L176) |
| Info | QPushButton | `InstalledStartupControls.__init__` | `lambda: self._enrollment_info.setVisible(self.enrollment_info_button.isChecked())` · [src/angerona/gui/installed_startup_controls.py:177](../../src/angerona/gui/installed_startup_controls.py#L177) |
| Remove… | QPushButton | `InstalledStartupControls.__init__` | `partial(self._confirm, 'revoke')` · [src/angerona/gui/installed_startup_controls.py:179](../../src/angerona/gui/installed_startup_controls.py#L179) |

## Live debug panel

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Connect | QPushButton | `LiveDebugPanel.__init__` | `self.connect_to_pid` · [src/angerona/gui/live_debug_panel.py:377](../../src/angerona/gui/live_debug_panel.py#L377) |
| Disconnect | QPushButton | `LiveDebugPanel.__init__` | `self.disconnect_stream` · [src/angerona/gui/live_debug_panel.py:380](../../src/angerona/gui/live_debug_panel.py#L380) |
| Add local review | QPushButton | `LiveDebugPanel.__init__` | `lambda: self.annotate_selected()` · [src/angerona/gui/live_debug_panel.py:421](../../src/angerona/gui/live_debug_panel.py#L421) |
| Export selected… | QPushButton | `LiveDebugPanel.__init__` | `lambda: self.export_selected()` · [src/angerona/gui/live_debug_panel.py:424](../../src/angerona/gui/live_debug_panel.py#L424) |

## Main window

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| ADAPTATION | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(adaptation_btn, self._open_adaptation, '#67e8f9')` · [src/angerona/gui/main_window.py:454](../../src/angerona/gui/main_window.py#L454) |
| SELF-TEST | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_self_test()` · [src/angerona/gui/main_window.py:465](../../src/angerona/gui/main_window.py#L465) |
| RED TEAM SIMULATION | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(sim_btn, self._open_simulation, '#fb7185')` · [src/angerona/gui/main_window.py:479](../../src/angerona/gui/main_window.py#L479) |
| CHILL MODE | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._toggle_eco_mode()` · [src/angerona/gui/main_window.py:504](../../src/angerona/gui/main_window.py#L504) |
| WORLD VIEW | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(worldview_btn, self._open_worldview, '#38bdf8')` · [src/angerona/gui/main_window.py:567](../../src/angerona/gui/main_window.py#L567) |
| SUITE MAP · 3D | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(self._suite_map_btn, self._open_suite_map, '#22d3ee')` · [src/angerona/gui/main_window.py:577](../../src/angerona/gui/main_window.py#L577) |
| ATT&CK MAP | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(attack_heatmap_btn, self._open_attack_heatmap, '#fb923c')` · [src/angerona/gui/main_window.py:585](../../src/angerona/gui/main_window.py#L585) |
| THREAT INTEL | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(self.threat_intel_btn, self._open_threat_intel, '#60a5fa')` · [src/angerona/gui/main_window.py:597](../../src/angerona/gui/main_window.py#L597) |
| SPYWAREGUARD | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(self._spyware_guard_btn, self._open_spyware_guard, '#94a3b8')` · [src/angerona/gui/main_window.py:607](../../src/angerona/gui/main_window.py#L607) |
| GITHUB TOOLS | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(self._github_tools_btn, self._open_github_tools, '#e2e8f0')` · [src/angerona/gui/main_window.py:625](../../src/angerona/gui/main_window.py#L625) |
| RULES & PLAYBOOKS | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(self._rules_playbooks_btn, self._open_rules_playbooks, '#a78bfa')` · [src/angerona/gui/main_window.py:634](../../src/angerona/gui/main_window.py#L634) |
| FORENSICS | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(forensics_btn, self._open_forensics_hub, '#c084fc')` · [src/angerona/gui/main_window.py:645](../../src/angerona/gui/main_window.py#L645) |
| LOCAL SOC | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(operations_btn, self._open_operations_center, '#22d3ee')` · [src/angerona/gui/main_window.py:655](../../src/angerona/gui/main_window.py#L655) |
| CONSOLE | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(console_btn, self._open_upgrade_console, '#2dd4bf')` · [src/angerona/gui/main_window.py:666](../../src/angerona/gui/main_window.py#L666) |
| SETUP | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(setup_btn, self._open_setup, '#f472b6')` · [src/angerona/gui/main_window.py:676](../../src/angerona/gui/main_window.py#L676) |
| HELP | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(self._help_btn, self._open_help, '#facc15')` · [src/angerona/gui/main_window.py:686](../../src/angerona/gui/main_window.py#L686) |
| SETTINGS | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(settings_btn, self._open_settings, '#cbd5e1')` · [src/angerona/gui/main_window.py:696](../../src/angerona/gui/main_window.py#L696) |
| STOP | HeaderActionButton | `MainWindow.__init__` | `lambda _checked=False: self._run_header_action(stop_btn, self._full_shutdown, '#ef4444')` · [src/angerona/gui/main_window.py:710](../../src/angerona/gui/main_window.py#L710) |
| Consilium · Pair council | QPushButton | `MainWindow.__init__` | `self._open_consilium` · [src/angerona/gui/main_window.py:786](../../src/angerona/gui/main_window.py#L786) |
| Live Alerts | Tab | `MainWindow.__init__` | [src/angerona/gui/main_window.py:793](../../src/angerona/gui/main_window.py#L793) |
| SOAR Queue | Tab | `MainWindow.__init__` | [src/angerona/gui/main_window.py:794](../../src/angerona/gui/main_window.py#L794) |
| 🛡 Scan Center | Tab | `MainWindow.__init__` | [src/angerona/gui/main_window.py:795](../../src/angerona/gui/main_window.py#L795) |
| UGCAP | Tab | `MainWindow.__init__` | [src/angerona/gui/main_window.py:796](../../src/angerona/gui/main_window.py#L796) |
| Workspace | Tab | `MainWindow.__init__` | [src/angerona/gui/main_window.py:892](../../src/angerona/gui/main_window.py#L892) |
| Updates | Menu | `MainWindow.__init__` | [src/angerona/gui/main_window.py:1106](../../src/angerona/gui/main_window.py#L1106) |
| Orbital overview | Tab | `MainWindow._apply_dashboard_display` | [src/angerona/gui/main_window.py:1467](../../src/angerona/gui/main_window.py#L1467) |
| Close | QPushButton | `MainWindow._open_usb_scan_review.create` | `dialog.close` · [src/angerona/gui/main_window.py:2059](../../src/angerona/gui/main_window.py#L2059) |
| Generated label | Tab | `MainWindow._open_help` | [src/angerona/gui/main_window.py:6162](../../src/angerona/gui/main_window.py#L6162) |
| ▶  Take the interactive tour | QPushButton | `MainWindow._open_help` | `lambda: (dlg.accept(), self._start_tour())` · [src/angerona/gui/main_window.py:6172](../../src/angerona/gui/main_window.py#L6172) |
| Close | QPushButton | `MainWindow._open_help` | `dlg.close` · [src/angerona/gui/main_window.py:6174](../../src/angerona/gui/main_window.py#L6174) |
| Open | QPushButton | `MainWindow._open_forensics_hub` | `_make(cb)` · [src/angerona/gui/main_window.py:6364](../../src/angerona/gui/main_window.py#L6364) |
| Close | QPushButton | `MainWindow._open_forensics_hub` | `dlg.close` · [src/angerona/gui/main_window.py:6372](../../src/angerona/gui/main_window.py#L6372) |
| Open Angerona | QAction | `MainWindow._build_tray` | `self._restore_from_background` · [src/angerona/gui/main_window.py:7397](../../src/angerona/gui/main_window.py#L7397) |
| Quit | QAction | `MainWindow._build_tray` | `self._quit` · [src/angerona/gui/main_window.py:7399](../../src/angerona/gui/main_window.py#L7399) |

## Mini scanner

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Run Mini Scan | QPushButton | `MiniScannerPanel.__init__` | [src/angerona/gui/mini_scanner.py:137](../../src/angerona/gui/mini_scanner.py#L137) |
| Open Mini Scanner | QPushButton | `MiniScannerPanel.__init__` | [src/angerona/gui/mini_scanner.py:138](../../src/angerona/gui/mini_scanner.py#L138) |
| Stop scan | QPushButton | `MiniScannerPanel.__init__` | [src/angerona/gui/mini_scanner.py:139](../../src/angerona/gui/mini_scanner.py#L139) |
| Locate Mini Scanner… | QPushButton | `MiniScannerPanel.__init__` | [src/angerona/gui/mini_scanner.py:141](../../src/angerona/gui/mini_scanner.py#L141) |
| Get Mini Scanner | QPushButton | `MiniScannerPanel.__init__` | [src/angerona/gui/mini_scanner.py:142](../../src/angerona/gui/mini_scanner.py#L142) |

## Normal log controls

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Block normal Python / Qt crash-log writes | QCheckBox | `NormalLogControls.__init__` | [src/angerona/gui/normal_log_controls.py:111](../../src/angerona/gui/normal_log_controls.py#L111) |
| Block for this run | QPushButton | `NormalLogControls.__init__` | `self._block` · [src/angerona/gui/normal_log_controls.py:129](../../src/angerona/gui/normal_log_controls.py#L129) |
| Allow within limits | QPushButton | `NormalLogControls.__init__` | `self._allow` · [src/angerona/gui/normal_log_controls.py:130](../../src/angerona/gui/normal_log_controls.py#L130) |
| Apply now / retry | QPushButton | `NormalLogControls.__init__` | `self._apply` · [src/angerona/gui/normal_log_controls.py:131](../../src/angerona/gui/normal_log_controls.py#L131) |

## Notification inbox

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Review | QPushButton | `_InboxDialog.__init__` | `self._review_selected` · [src/angerona/gui/notification_inbox.py:62](../../src/angerona/gui/notification_inbox.py#L62) |
| Dismiss | QPushButton | `_InboxDialog.__init__` | `self._dismiss_selected` · [src/angerona/gui/notification_inbox.py:63](../../src/angerona/gui/notification_inbox.py#L63) |
| Close | QPushButton | `_InboxDialog.__init__` | `self.close` · [src/angerona/gui/notification_inbox.py:64](../../src/angerona/gui/notification_inbox.py#L64) |

## Ollama status

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Start / check Ollama | QPushButton | `OllamaStatusPanel.__init__` | `self.start_service` · [src/angerona/gui/ollama_status.py:28](../../src/angerona/gui/ollama_status.py#L28) |

## Operations center

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Generated label or icon | QPushButton | `_TransferReviewDialog.__init__` | [src/angerona/gui/operations_center.py:150](../../src/angerona/gui/operations_center.py#L150) |
| Choose policy… | QPushButton | `_TransferReviewDialog.__init__` | [src/angerona/gui/operations_center.py:152](../../src/angerona/gui/operations_center.py#L152) |
| Choose ssl.log… | QPushButton | `_TransferReviewDialog.__init__` | [src/angerona/gui/operations_center.py:154](../../src/angerona/gui/operations_center.py#L154) |
| Review | QPushButton | `_TransferReviewDialog.__init__` | `on_review` · [src/angerona/gui/operations_center.py:172](../../src/angerona/gui/operations_center.py#L172) |
| Close | QPushButton | `_TransferReviewDialog.__init__` | `self.close` · [src/angerona/gui/operations_center.py:175](../../src/angerona/gui/operations_center.py#L175) |
| ↻ Refresh | QPushButton | `OperationsCenterDialog.__init__` | `lambda: self.refresh_all(user_requested=True)` · [src/angerona/gui/operations_center.py:476](../../src/angerona/gui/operations_center.py#L476) |
| Overview | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:486](../../src/angerona/gui/operations_center.py#L486) |
| Cases | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:487](../../src/angerona/gui/operations_center.py#L487) |
| Hunt | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:488](../../src/angerona/gui/operations_center.py#L488) |
| Assets | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:489](../../src/angerona/gui/operations_center.py#L489) |
| Detection Content | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:490](../../src/angerona/gui/operations_center.py#L490) |
| Fleet Center | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:498](../../src/angerona/gui/operations_center.py#L498) |
| DetectionForge | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:515](../../src/angerona/gui/operations_center.py#L515) |
| AegisPath | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:521](../../src/angerona/gui/operations_center.py#L521) |
| Parity & Interop | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:522](../../src/angerona/gui/operations_center.py#L522) |
| Audit | Tab | `OperationsCenterDialog.__init__` | [src/angerona/gui/operations_center.py:523](../../src/angerona/gui/operations_center.py#L523) |
| Generated label or icon | QPushButton | `OperationsCenterDialog.__init__` | `lambda _checked=False, name=key: self._callback(name)` · [src/angerona/gui/operations_center.py:536](../../src/angerona/gui/operations_center.py#L536) |
| Close | QPushButton | `OperationsCenterDialog.__init__` | `self.close` · [src/angerona/gui/operations_center.py:540](../../src/angerona/gui/operations_center.py#L540) |
| + Create | QPushButton | `OperationsCenterDialog._build_cases` | `self._create_case` · [src/angerona/gui/operations_center.py:658](../../src/angerona/gui/operations_center.py#L658) |
| Legal hold | QCheckBox | `OperationsCenterDialog._build_cases` | [src/angerona/gui/operations_center.py:695](../../src/angerona/gui/operations_center.py#L695) |
| Update | QPushButton | `OperationsCenterDialog._build_cases` | [src/angerona/gui/operations_center.py:696](../../src/angerona/gui/operations_center.py#L696) |
| Add note | QPushButton | `OperationsCenterDialog._build_cases` | `self._add_case_note` · [src/angerona/gui/operations_center.py:707](../../src/angerona/gui/operations_center.py#L707) |
| Export sanitized | QPushButton | `OperationsCenterDialog._build_cases` | `self._export_case` · [src/angerona/gui/operations_center.py:709](../../src/angerona/gui/operations_center.py#L709) |
| Run hunt | QPushButton | `OperationsCenterDialog._build_hunt` | `self._run_hunt` · [src/angerona/gui/operations_center.py:746](../../src/angerona/gui/operations_center.py#L746) |
| Attach evidence metadata | QPushButton | `OperationsCenterDialog._build_hunt` | `self._attach_hunt_evidence` · [src/angerona/gui/operations_center.py:762](../../src/angerona/gui/operations_center.py#L762) |
| Collect inventory | QPushButton | `OperationsCenterDialog._build_assets` | `self._collect_inventory` · [src/angerona/gui/operations_center.py:782](../../src/angerona/gui/operations_center.py#L782) |
| Stage package… | QPushButton | `OperationsCenterDialog._build_detections` | `self._stage_detection` · [src/angerona/gui/operations_center.py:801](../../src/angerona/gui/operations_center.py#L801) |
| Activate selected | QPushButton | `OperationsCenterDialog._build_detections` | `self._activate_detection` · [src/angerona/gui/operations_center.py:803](../../src/angerona/gui/operations_center.py#L803) |
| Rollback selected package | QPushButton | `OperationsCenterDialog._build_detections` | `self._rollback_detection` · [src/angerona/gui/operations_center.py:807](../../src/angerona/gui/operations_center.py#L807) |
| Export append-only audit… | QPushButton | `OperationsCenterDialog._build_audit` | `self._export_audit` · [src/angerona/gui/operations_center.py:836](../../src/angerona/gui/operations_center.py#L836) |
| Import local evidence… | QPushButton | `OperationsCenterDialog._build_interoperability` | `self._import_security_evidence` · [src/angerona/gui/operations_center.py:879](../../src/angerona/gui/operations_center.py#L879) |
| Review encrypted transfers… | QPushButton | `OperationsCenterDialog._build_interoperability` | `self.transfer_review.show`, `self.transfer_review.raise_`, `self.transfer_review.activateWindow` · [src/angerona/gui/operations_center.py:889](../../src/angerona/gui/operations_center.py#L889) |
| Run guarded snapshot | QPushButton | `OperationsCenterDialog._build_interoperability` | `self._run_osquery_snapshot` · [src/angerona/gui/operations_center.py:911](../../src/angerona/gui/operations_center.py#L911) |

## Pages

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Refresh | QPushButton | `EventsWindow.__init__` | `self._refresh` · [src/angerona/gui/pages.py:2094](../../src/angerona/gui/pages.py#L2094) |
| Close | QPushButton | `EventsWindow.__init__` | `self.close` · [src/angerona/gui/pages.py:2096](../../src/angerona/gui/pages.py#L2096) |
| Turn all on | QPushButton | `ModulesStatusWindow.__init__` | `self._turn_all_on` · [src/angerona/gui/pages.py:2550](../../src/angerona/gui/pages.py#L2550) |
| Review all needing attention | QPushButton | `ModulesStatusWindow.__init__` | `lambda: self._reset_filters('Needs attention')` · [src/angerona/gui/pages.py:2566](../../src/angerona/gui/pages.py#L2566) |
| Clear filters | QPushButton | `ModulesStatusWindow.__init__` | `lambda: self._reset_filters('All status')` · [src/angerona/gui/pages.py:2570](../../src/angerona/gui/pages.py#L2570) |
| Refresh | QPushButton | `ModulesStatusWindow.__init__` | `self._refresh` · [src/angerona/gui/pages.py:2573](../../src/angerona/gui/pages.py#L2573) |
| Close | QPushButton | `ModulesStatusWindow.__init__` | `self.close` · [src/angerona/gui/pages.py:2576](../../src/angerona/gui/pages.py#L2576) |
| Generate advisory + vetted plan | QPushButton | `ThreatWindow.__init__` | `self._attempt_fix` · [src/angerona/gui/pages.py:3034](../../src/angerona/gui/pages.py#L3034) |
| Apply vetted typed fixes… | QPushButton | `ThreatWindow.__init__` | `self._apply_fix` · [src/angerona/gui/pages.py:3036](../../src/angerona/gui/pages.py#L3036) |
| Harden system | QPushButton | `ThreatWindow.__init__` | `self._harden` · [src/angerona/gui/pages.py:3039](../../src/angerona/gui/pages.py#L3039) |
| Blast radius | QPushButton | `ThreatWindow.__init__` | `self._open_blast` · [src/angerona/gui/pages.py:3041](../../src/angerona/gui/pages.py#L3041) |
| Shark vs Shield | QPushButton | `ThreatWindow.__init__` | `self._open_collision` · [src/angerona/gui/pages.py:3043](../../src/angerona/gui/pages.py#L3043) |
| Refresh | QPushButton | `ThreatWindow.__init__` | `self._refresh` · [src/angerona/gui/pages.py:3045](../../src/angerona/gui/pages.py#L3045) |
| Refresh | QPushButton | `BlastRadiusDialog.__init__` | `self._refresh` · [src/angerona/gui/pages.py:3392](../../src/angerona/gui/pages.py#L3392) |
| Close | QPushButton | `BlastRadiusDialog.__init__` | `self.close` · [src/angerona/gui/pages.py:3394](../../src/angerona/gui/pages.py#L3394) |
| Refresh | QPushButton | `CollisionView.__init__` | `self._refresh` · [src/angerona/gui/pages.py:3517](../../src/angerona/gui/pages.py#L3517) |
| Close | QPushButton | `CollisionView.__init__` | `self.close` · [src/angerona/gui/pages.py:3519](../../src/angerona/gui/pages.py#L3519) |
| Generated label or icon | QPushButton | `CollisionView._verdict_detail` | `lambda: webbrowser.open(url)` · [src/angerona/gui/pages.py:3617](../../src/angerona/gui/pages.py#L3617) |
| Copy details | QPushButton | `CollisionView._verdict_detail` | `lambda: QApplication.clipboard().setText(det.toPlainText())` · [src/angerona/gui/pages.py:3620](../../src/angerona/gui/pages.py#L3620) |
| Close | QPushButton | `CollisionView._verdict_detail` | `dlg.close` · [src/angerona/gui/pages.py:3623](../../src/angerona/gui/pages.py#L3623) |
| Shark — lure drops, discovery, BYOVD driver-drop, exfil markers | QCheckBox | `RedTeamSimulationDialog.__init__` | [src/angerona/gui/pages.py:3704](../../src/angerona/gui/pages.py#L3704) |
| APT Red-Team — credential-access, WMI persistence, defense-evasion markers | QCheckBox | `RedTeamSimulationDialog.__init__` | [src/angerona/gui/pages.py:3706](../../src/angerona/gui/pages.py#L3706) |
| New | QPushButton | `RedTeamSimulationDialog.__init__` | `self._new_custom` · [src/angerona/gui/pages.py:3746](../../src/angerona/gui/pages.py#L3746) |
| Save / Update | QPushButton | `RedTeamSimulationDialog.__init__` | `self._save_custom` · [src/angerona/gui/pages.py:3748](../../src/angerona/gui/pages.py#L3748) |
| Delete | QPushButton | `RedTeamSimulationDialog.__init__` | `self._delete_custom` · [src/angerona/gui/pages.py:3750](../../src/angerona/gui/pages.py#L3750) |
| Cancel | QPushButton | `RedTeamSimulationDialog.__init__` | `self.reject` · [src/angerona/gui/pages.py:3777](../../src/angerona/gui/pages.py#L3777) |
| ▶  Run simulation | QPushButton | `RedTeamSimulationDialog.__init__` | `self._on_run` · [src/angerona/gui/pages.py:3779](../../src/angerona/gui/pages.py#L3779) |
| Columns | QPushButton | `ModulesPanel.__init__` | `self._toggle_contract_columns` · [src/angerona/gui/pages.py:4009](../../src/angerona/gui/pages.py#L4009) |
| Filters | QPushButton | `ModulesPanel.__init__` | `self._filters_row.setVisible` · [src/angerona/gui/pages.py:4048](../../src/angerona/gui/pages.py#L4048) |
| Close | QPushButton | `ModuleHealthEvidenceDialog.__init__` | `self.close` · [src/angerona/gui/pages.py:4577](../../src/angerona/gui/pages.py#L4577) |
| Close | QPushButton | `ModuleAssuranceDialog.__init__` | `self.close` · [src/angerona/gui/pages.py:4711](../../src/angerona/gui/pages.py#L4711) |
| Overview | Tab | `ModuleInspector.__init__` | [src/angerona/gui/pages.py:4782](../../src/angerona/gui/pages.py#L4782) |
| Assurance | Tab | `ModuleInspector.__init__` | [src/angerona/gui/pages.py:4783](../../src/angerona/gui/pages.py#L4783) |
| Contract v12 | Tab | `ModuleInspector.__init__` | [src/angerona/gui/pages.py:4784](../../src/angerona/gui/pages.py#L4784) |
| ⚡ Performance | Tab | `ModuleInspector.__init__` | [src/angerona/gui/pages.py:4785](../../src/angerona/gui/pages.py#L4785) |
| 📋 History | Tab | `ModuleInspector.__init__` | [src/angerona/gui/pages.py:4786](../../src/angerona/gui/pages.py#L4786) |
| 🔗 Dependencies | Tab | `ModuleInspector.__init__` | [src/angerona/gui/pages.py:4787](../../src/angerona/gui/pages.py#L4787) |
| API Keys | Tab | `ModuleInspector.__init__` | [src/angerona/gui/pages.py:4789](../../src/angerona/gui/pages.py#L4789) |
| Help | Tab | `ModuleInspector.__init__` | [src/angerona/gui/pages.py:4790](../../src/angerona/gui/pages.py#L4790) |
| Generated label or icon | QPushButton | `ModuleInspector._overview_tab` | `self._open_health_evidence` · [src/angerona/gui/pages.py:4825](../../src/angerona/gui/pages.py#L4825) |
| Inspect capability assurance… | QPushButton | `ModuleInspector._overview_tab` | `self._open_assurance` · [src/angerona/gui/pages.py:4833](../../src/angerona/gui/pages.py#L4833) |
| Generated label or icon | QPushButton | `ModuleInspector._overview_tab` | `self._toggle` · [src/angerona/gui/pages.py:4844](../../src/angerona/gui/pages.py#L4844) |
| Restart module | QPushButton | `ModuleInspector._overview_tab` | `self._restart` · [src/angerona/gui/pages.py:4845](../../src/angerona/gui/pages.py#L4845) |
| Run self-test | QPushButton | `ModuleInspector._overview_tab` | `self._selftest` · [src/angerona/gui/pages.py:4848](../../src/angerona/gui/pages.py#L4848) |
| Open source sandbox | QPushButton | `ModuleInspector._overview_tab` | `self._open_in_sandbox` · [src/angerona/gui/pages.py:4853](../../src/angerona/gui/pages.py#L4853) |
| Open every deduction, file path, GitHub line, and red source highlight | QPushButton | `ModuleInspector._assurance_tab` | `self._open_assurance` · [src/angerona/gui/pages.py:4915](../../src/angerona/gui/pages.py#L4915) |
| Copy contract JSON | QPushButton | `ModuleInspector._contract_tab` | `lambda: QGuiApplication.clipboard().setText(self._contract_body.toPlainText())` · [src/angerona/gui/pages.py:4936](../../src/angerona/gui/pages.py#L4936) |
| Open source sandbox | QPushButton | `ModuleInspector._deps_tab` | `self._open_in_sandbox` · [src/angerona/gui/pages.py:5059](../../src/angerona/gui/pages.py#L5059) |
| Open Settings ▸ API Keys | QPushButton | `ModuleInspector._api_keys_tab` | `self._open_api_key_settings` · [src/angerona/gui/pages.py:5164](../../src/angerona/gui/pages.py#L5164) |
| Open full instructions | QPushButton | `ModuleInspector._help_tab` | `self._open_help` · [src/angerona/gui/pages.py:5190](../../src/angerona/gui/pages.py#L5190) |
| Close | QPushButton | `ModuleInspector._open_help` | `dlg.close` · [src/angerona/gui/pages.py:5201](../../src/angerona/gui/pages.py#L5201) |
| Allow | QPushButton | `AlertDetailDialog.__init__` | `self._act_allow` · [src/angerona/gui/pages.py:5944](../../src/angerona/gui/pages.py#L5944) |
| Undo Allow | QPushButton | `AlertDetailDialog.__init__` | `self._act_undo_allow` · [src/angerona/gui/pages.py:5948](../../src/angerona/gui/pages.py#L5948) |
| Block | QPushButton | `AlertDetailDialog.__init__` | `self._act_block` · [src/angerona/gui/pages.py:5951](../../src/angerona/gui/pages.py#L5951) |
| Analyze | QPushButton | `AlertDetailDialog.__init__` | `self._act_analyze` · [src/angerona/gui/pages.py:5955](../../src/angerona/gui/pages.py#L5955) |
| 🔎 Research | QPushButton | `AlertDetailDialog.__init__` | `self._act_research` · [src/angerona/gui/pages.py:5956](../../src/angerona/gui/pages.py#L5956) |
| 📋 Copy | QPushButton | `AlertDetailDialog.__init__` | `self._act_copy` · [src/angerona/gui/pages.py:5957](../../src/angerona/gui/pages.py#L5957) |
| Close | QPushButton | `AlertDetailDialog.__init__` | `self.close` · [src/angerona/gui/pages.py:5969](../../src/angerona/gui/pages.py#L5969) |
| Details | QPushButton | `AlertsPanel.__init__` | `self._toggle_preview` · [src/angerona/gui/pages.py:6324](../../src/angerona/gui/pages.py#L6324) |
| Columns | QPushButton | `AlertsPanel.__init__` | [src/angerona/gui/pages.py:6332](../../src/angerona/gui/pages.py#L6332) |
| Artifact path | QAction | `AlertsPanel.__init__` | `self._update_optional_columns` · [src/angerona/gui/pages.py:6334](../../src/angerona/gui/pages.py#L6334) |
| Inline Allow / Block / Analyze | QAction | `AlertsPanel.__init__` | `self._update_optional_columns` · [src/angerona/gui/pages.py:6339](../../src/angerona/gui/pages.py#L6339) |
| 🛡  Scan Center | QPushButton | `AlertsPanel.__init__` | `lambda _checked=False: self.scan_requested.emit()` · [src/angerona/gui/pages.py:6351](../../src/angerona/gui/pages.py#L6351) |
| Allow | QPushButton | `AlertsPanel._make_allow_btn` | `lambda: self._allow_event(event)` · [src/angerona/gui/pages.py:6555](../../src/angerona/gui/pages.py#L6555) |
| Block | QPushButton | `AlertsPanel._make_block_btn` | `lambda: self._block_event(event)` · [src/angerona/gui/pages.py:6566](../../src/angerona/gui/pages.py#L6566) |
| Analyze | QPushButton | `AlertsPanel._make_analyze_btn` | `lambda: self._analyze_event(event, btn)` · [src/angerona/gui/pages.py:6580](../../src/angerona/gui/pages.py#L6580) |
| Review details | QPushButton | `SoarPanel.__init__` | `self._review_selected` · [src/angerona/gui/pages.py:7289](../../src/angerona/gui/pages.py#L7289) |
| Approve | QPushButton | `SoarPanel.__init__` | `self._approve_selected` · [src/angerona/gui/pages.py:7296](../../src/angerona/gui/pages.py#L7296) |
| Reject / Dismiss | QPushButton | `SoarPanel.__init__` | `self._dismiss_selected` · [src/angerona/gui/pages.py:7306](../../src/angerona/gui/pages.py#L7306) |
| Execute approved containment | QPushButton | `SoarPanel.__init__` | `self._execute_selected` · [src/angerona/gui/pages.py:7314](../../src/angerona/gui/pages.py#L7314) |
| 🤖 Ask AI (selected) | QPushButton | `SoarPanel.__init__` | `self._consult_ai_selected` · [src/angerona/gui/pages.py:7331](../../src/angerona/gui/pages.py#L7331) |
| 🤖 Consult AI on queue | QPushButton | `SoarPanel.__init__` | `self._consult_ai` · [src/angerona/gui/pages.py:7338](../../src/angerona/gui/pages.py#L7338) |
| Archive & clear history | QPushButton | `SoarPanel.__init__` | `self._clear` · [src/angerona/gui/pages.py:7344](../../src/angerona/gui/pages.py#L7344) |
| Restore last clear | QPushButton | `SoarPanel.__init__` | `self._restore_last_clear` · [src/angerona/gui/pages.py:7350](../../src/angerona/gui/pages.py#L7350) |
| Review details | QAction | `SoarPanel._row_context_menu` | [src/angerona/gui/pages.py:8151](../../src/angerona/gui/pages.py#L8151) |
| Approve | QAction | `SoarPanel._row_context_menu` | [src/angerona/gui/pages.py:8152](../../src/angerona/gui/pages.py#L8152) |
| Execute approved containment | QAction | `SoarPanel._row_context_menu` | [src/angerona/gui/pages.py:8153](../../src/angerona/gui/pages.py#L8153) |
| Reject / Dismiss | QAction | `SoarPanel._row_context_menu` | [src/angerona/gui/pages.py:8154](../../src/angerona/gui/pages.py#L8154) |
| 🤖 Ask AI about this alert | QAction | `SoarPanel._row_context_menu` | [src/angerona/gui/pages.py:8155](../../src/angerona/gui/pages.py#L8155) |
| 📋 Copy message | QAction | `SoarPanel._row_context_menu` | [src/angerona/gui/pages.py:8156](../../src/angerona/gui/pages.py#L8156) |
| Pause | QPushButton | `StatusStrip.__init__` | `self._pause_changed` · [src/angerona/gui/pages.py:8558](../../src/angerona/gui/pages.py#L8558) |
| 🎓 Flight Instructor Mode — AI coaching narration | QCheckBox | `SharkMonitorDialog.__init__` | [src/angerona/gui/pages.py:9019](../../src/angerona/gui/pages.py#L9019) |
| Close (drill keeps running) | QPushButton | `SharkMonitorDialog.__init__` | `self.hide` · [src/angerona/gui/pages.py:9062](../../src/angerona/gui/pages.py#L9062) |
| AngeronaPatch | QPushButton | `AARDialog.__init__` | `self._open_patch_center` · [src/angerona/gui/pages.py:9454](../../src/angerona/gui/pages.py#L9454) |
| Diagnostics / Explain failures | QPushButton | `AARDialog.__init__` | `self._open_diagnostics` · [src/angerona/gui/pages.py:9459](../../src/angerona/gui/pages.py#L9459) |
| Generated label or icon | QPushButton | `AARDialog.__init__` | `self.refresh` · [src/angerona/gui/pages.py:9471](../../src/angerona/gui/pages.py#L9471) |
| Generated label or icon | QPushButton | `AARDialog.__init__` | `self._attempt_fix` · [src/angerona/gui/pages.py:9478](../../src/angerona/gui/pages.py#L9478) |
| ✓  Test Fix Again | QPushButton | `AARDialog.__init__` | `self._attempt_fix` · [src/angerona/gui/pages.py:9491](../../src/angerona/gui/pages.py#L9491) |
| </>  Open Fix Source | QPushButton | `AARDialog.__init__` | `self._open_fix_source` · [src/angerona/gui/pages.py:9499](../../src/angerona/gui/pages.py#L9499) |
| 🧹  Clean & Close | QPushButton | `AARDialog.__init__` | `self._clean_and_close` · [src/angerona/gui/pages.py:9507](../../src/angerona/gui/pages.py#L9507) |
| Overview | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10028](../../src/angerona/gui/pages.py#L10028) |
| Information | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10029](../../src/angerona/gui/pages.py#L10029) |
| General | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10030](../../src/angerona/gui/pages.py#L10030) |
| System | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10031](../../src/angerona/gui/pages.py#L10031) |
| Watchdog | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10034](../../src/angerona/gui/pages.py#L10034) |
| Adversary Combat | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10035](../../src/angerona/gui/pages.py#L10035) |
| Enterprise | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10036](../../src/angerona/gui/pages.py#L10036) |
| Integrations | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10037](../../src/angerona/gui/pages.py#L10037) |
| ARIA | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10038](../../src/angerona/gui/pages.py#L10038) |
| Trusted Processes | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10039](../../src/angerona/gui/pages.py#L10039) |
| Mobile Integration | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10040](../../src/angerona/gui/pages.py#L10040) |
| API Keys | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10041](../../src/angerona/gui/pages.py#L10041) |
| Self-Test | Tab | `SettingsDialog.__init__` | [src/angerona/gui/pages.py:10044](../../src/angerona/gui/pages.py#L10044) |
| Restore privacy defaults | QPushButton | `SettingsDialog.__init__` | `self._restore_privacy_defaults` · [src/angerona/gui/pages.py:10056](../../src/angerona/gui/pages.py#L10056) |
| Open Tab Code Sandbox | QPushButton | `SettingsDialog.__init__` | `self._open_current_tab_sandbox` · [src/angerona/gui/pages.py:10065](../../src/angerona/gui/pages.py#L10065) |
| Save | QPushButton | `SettingsDialog.__init__` | `self._save` · [src/angerona/gui/pages.py:10073](../../src/angerona/gui/pages.py#L10073) |
| Cancel | QPushButton | `SettingsDialog.__init__` | `self.close` · [src/angerona/gui/pages.py:10074](../../src/angerona/gui/pages.py#L10074) |
| Take me there | QPushButton | `SettingsDialog._tab_information` | `self._info_navigate` · [src/angerona/gui/pages.py:10496](../../src/angerona/gui/pages.py#L10496) |
| Enable interface motion | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10717](../../src/angerona/gui/pages.py#L10717) |
| Compact header: group tools into tree menus | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10725](../../src/angerona/gui/pages.py#L10725) |
| Adaptive background scan pacing | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10734](../../src/angerona/gui/pages.py#L10734) |
| Show the holographic Angerona Orb when windows minimize | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10743](../../src/angerona/gui/pages.py#L10743) |
| Run Angerona with administrator privileges | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10758](../../src/angerona/gui/pages.py#L10758) |
| Require signed After-Action Reports (refuse unsigned/forged self-hardening input) | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10778](../../src/angerona/gui/pages.py#L10778) |
| Offload ransomware entropy scanning to worker processes (experimental) | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10787](../../src/angerona/gui/pages.py#L10787) |
| Check now | QPushButton | `SettingsDialog._tab_general` | `self._on_check_updates` · [src/angerona/gui/pages.py:10803](../../src/angerona/gui/pages.py#L10803) |
| Check Angerona source and releases once a day while open (network) | QCheckBox | `SettingsDialog._tab_general` | `self._on_daily_update_staged` · [src/angerona/gui/pages.py:10807](../../src/angerona/gui/pages.py#L10807) |
| Check GitHub every 30 minutes and download new versions in the background (network) | QCheckBox | `SettingsDialog._tab_general` | `self._on_auto_update_staged`, `self._on_daily_update_staged` · [src/angerona/gui/pages.py:10812](../../src/angerona/gui/pages.py#L10812) |
| Install downloaded updates and restart automatically (waits for running work) | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10820](../../src/angerona/gui/pages.py#L10820) |
| Enable maintained scanner integrations | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10868](../../src/angerona/gui/pages.py#L10868) |
| Prepare the pinned Zero-Breach scanner after the dashboard opens | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10870](../../src/angerona/gui/pages.py#L10870) |
| Allow verified downloads for missing scanner files | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10872](../../src/angerona/gui/pages.py#L10872) |
| Check maintained GitHub tools daily; prepare and test reviewed managed updates | QCheckBox | `SettingsDialog._tab_general` | `self._on_daily_update_staged` · [src/angerona/gui/pages.py:10874](../../src/angerona/gui/pages.py#L10874) |
| Automatically request network lockdown for confirmed breaches | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10903](../../src/angerona/gui/pages.py#L10903) |
| Automatically try verified recovery when source startup fails | QCheckBox | `SettingsDialog._tab_general` | `self._startup_recovery_github_enabled.setEnabled` · [src/angerona/gui/pages.py:10910](../../src/angerona/gui/pages.py#L10910) |
| Allow public GitHub source candidates during startup recovery | QCheckBox | `SettingsDialog._tab_general` | [src/angerona/gui/pages.py:10913](../../src/angerona/gui/pages.py#L10913) |
| Arm Adversary Combat and act automatically on my behalf | QCheckBox | `SettingsDialog._tab_adversary_combat` | [src/angerona/gui/pages.py:10953](../../src/angerona/gui/pages.py#L10953) |
| Block the named remote IP and offending program at Windows Firewall | QCheckBox | `SettingsDialog._tab_adversary_combat` | [src/angerona/gui/pages.py:11011](../../src/angerona/gui/pages.py#L11011) |
| Quarantine the exact file artifact (reversible) | QCheckBox | `SettingsDialog._tab_adversary_combat` | [src/angerona/gui/pages.py:11017](../../src/angerona/gui/pages.py#L11017) |
| Automatically isolate the whole host on critical/correlated attack evidence | QCheckBox | `SettingsDialog._tab_adversary_combat` | [src/angerona/gui/pages.py:11023](../../src/angerona/gui/pages.py#L11023) |
| Keep Smart Deception honeypots active automatically | QCheckBox | `SettingsDialog._tab_adversary_combat` | [src/angerona/gui/pages.py:11029](../../src/angerona/gui/pages.py#L11029) |
| Refresh action history | QPushButton | `SettingsDialog._tab_adversary_combat` | `self._refresh_combat_actions` · [src/angerona/gui/pages.py:11054](../../src/angerona/gui/pages.py#L11054) |
| Undo selected | QPushButton | `SettingsDialog._tab_adversary_combat` | `self._undo_selected_combat_action` · [src/angerona/gui/pages.py:11055](../../src/angerona/gui/pages.py#L11055) |
| Undo all reversible | QPushButton | `SettingsDialog._tab_adversary_combat` | `self._undo_all_combat_actions` · [src/angerona/gui/pages.py:11056](../../src/angerona/gui/pages.py#L11056) |
| Generated label or icon | QCheckBox | `SettingsDialog._tab_system` | [src/angerona/gui/pages.py:11407](../../src/angerona/gui/pages.py#L11407) |
| Enable local MCP server on port | QCheckBox | `SettingsDialog._tab_system` | `self._mcp_port.setEnabled` · [src/angerona/gui/pages.py:11431](../../src/angerona/gui/pages.py#L11431) |
| Start in Chill Mode (network-first, low-resource all-day monitoring) | QCheckBox | `SettingsDialog._tab_system` | [src/angerona/gui/pages.py:11445](../../src/angerona/gui/pages.py#L11445) |
| Confirm & reset USB PIN | QPushButton | `SettingsDialog._tab_system` | `self._reset_usb_pin` · [src/angerona/gui/pages.py:11501](../../src/angerona/gui/pages.py#L11501) |
| Launch the Black Box recorder automatically with Angerona | QCheckBox | `SettingsDialog._tab_system` | [src/angerona/gui/pages.py:11538](../../src/angerona/gui/pages.py#L11538) |
| Collect Windows session security events after restart (read-only) | QCheckBox | `SettingsDialog._tab_system` | [src/angerona/gui/pages.py:11556](../../src/angerona/gui/pages.py#L11556) |
| Inventory current-user Chromium extension manifests after restart | QCheckBox | `SettingsDialog._tab_system` | [src/angerona/gui/pages.py:11563](../../src/angerona/gui/pages.py#L11563) |
| Enable same-user live diagnostic sharing after restart | QCheckBox | `SettingsDialog._tab_system` | [src/angerona/gui/pages.py:11580](../../src/angerona/gui/pages.py#L11580) |
| Refresh connection status | QPushButton | `SettingsDialog._tab_system` | `self._refresh_live_debug_status` · [src/angerona/gui/pages.py:11600](../../src/angerona/gui/pages.py#L11600) |
| Copy AI reader command | QPushButton | `SettingsDialog._tab_system` | `self._copy_live_debug_command` · [src/angerona/gui/pages.py:11602](../../src/angerona/gui/pages.py#L11602) |
| Place hidden honeytokens in my Desktop/Documents/AppData (advanced opt-in) | QCheckBox | `SettingsDialog._tab_system` | [src/angerona/gui/pages.py:11611](../../src/angerona/gui/pages.py#L11611) |
| Enable native eBPF kernel telemetry (Linux + BCC + root only) | QCheckBox | `SettingsDialog._tab_system` | [src/angerona/gui/pages.py:11631](../../src/angerona/gui/pages.py#L11631) |
| Automatically remove old runtime alert archives | QCheckBox | `SettingsDialog._alert_retention_controls` | `widget.setEnabled` · [src/angerona/gui/pages.py:11691](../../src/angerona/gui/pages.py#L11691) |
| Clean archives now | QPushButton | `SettingsDialog._alert_retention_controls` | `self._request_alert_cleanup` · [src/angerona/gui/pages.py:11723](../../src/angerona/gui/pages.py#L11723) |
| Refresh status | QPushButton | `SettingsDialog._alert_retention_controls` | `self._refresh_alert_cleanup` · [src/angerona/gui/pages.py:11727](../../src/angerona/gui/pages.py#L11727) |
| Enable authenticated local fleet service | QCheckBox | `SettingsDialog._tab_enterprise` | [src/angerona/gui/pages.py:11780](../../src/angerona/gui/pages.py#L11780) |
| Refresh assessment | QPushButton | `SettingsDialog._tab_enterprise` | `self._refresh_enterprise_assessment` · [src/angerona/gui/pages.py:11841](../../src/angerona/gui/pages.py#L11841) |
| Build current causal snapshot | QPushButton | `SettingsDialog._tab_enterprise` | `self._refresh_enterprise_causal` · [src/angerona/gui/pages.py:11842](../../src/angerona/gui/pages.py#L11842) |
| Copy fleet API contract | QPushButton | `SettingsDialog._tab_enterprise` | `self._copy_fleet_api_contract` · [src/angerona/gui/pages.py:11843](../../src/angerona/gui/pages.py#L11843) |
| Copy public-safe evidence | QPushButton | `SettingsDialog._tab_enterprise` | `self._copy_enterprise_evidence` · [src/angerona/gui/pages.py:11848](../../src/angerona/gui/pages.py#L11848) |
| Browse… | QPushButton | `SettingsDialog._tab_integrations` | `select_ca_file` · [src/angerona/gui/pages.py:12030](../../src/angerona/gui/pages.py#L12030) |
| I explicitly approve plaintext TCP/UDP export | QCheckBox | `SettingsDialog._tab_integrations` | [src/angerona/gui/pages.py:12053](../../src/angerona/gui/pages.py#L12053) |
| Include raw event summaries instead of privacy-redacted summaries | QCheckBox | `SettingsDialog._tab_integrations` | [src/angerona/gui/pages.py:12059](../../src/angerona/gui/pages.py#L12059) |
| I explicitly approve a non-loopback receiver bind | QCheckBox | `SettingsDialog._tab_integrations` | [src/angerona/gui/pages.py:12117](../../src/angerona/gui/pages.py#L12117) |
| Explain trust and delivery details | QPushButton | `SettingsDialog._tab_integrations` | `self._show_integration_details` · [src/angerona/gui/pages.py:12142](../../src/angerona/gui/pages.py#L12142) |
| Enable ARIA (HUD + local assistant) | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12190](../../src/angerona/gui/pages.py#L12190) |
| Scale cosmetic/UI work to live load (never throttles detection/response) | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12208](../../src/angerona/gui/pages.py#L12208) |
| Speak threat narration and accept voice commands ('hey aria') | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12214](../../src/angerona/gui/pages.py#L12214) |
| Allow ElevenLabs cloud TTS (opt-in egress; else local SAPI/pyttsx3) | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12217](../../src/angerona/gui/pages.py#L12217) |
| Allow sanitized cloud-AI fallback when local Ollama is offline | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12220](../../src/angerona/gui/pages.py#L12220) |
| Allow privacy-sanitized live-alert evidence to use cloud AI after local triage | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12227](../../src/angerona/gui/pages.py#L12227) |
| Download verified offline speech model (39 MB) | QPushButton | `SettingsDialog._tab_aria` | `self._install_voice_model` · [src/angerona/gui/pages.py:12253](../../src/angerona/gui/pages.py#L12253) |
| Remember a short room discussion and allow no-wake follow-up questions | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12273](../../src/angerona/gui/pages.py#L12273) |
| Always-listen: accept every multi-word utterance without saying ARIA | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12278](../../src/angerona/gui/pages.py#L12278) |
| Enable camera hand-gesture navigation | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12297](../../src/angerona/gui/pages.py#L12297) |
| Push CRITICAL posture to a channel | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12322](../../src/angerona/gui/pages.py#L12322) |
| Scan a mailbox for phishing (read-only IMAP, local scoring) | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12342](../../src/angerona/gui/pages.py#L12342) |
| Allow headless research fetches (else open vetted lookups in the browser) | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12380](../../src/angerona/gui/pages.py#L12380) |
| Chat with ARIA from Microsoft Teams (needs an Azure Bot) | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12388](../../src/angerona/gui/pages.py#L12388) |
| JWT bypass unavailable in saved settings (direct-loopback tests only) | QCheckBox | `SettingsDialog._tab_aria` | [src/angerona/gui/pages.py:12415](../../src/angerona/gui/pages.py#L12415) |
| 🔊  Test voice | QPushButton | `SettingsDialog._tab_aria` | `self._aria_test_voice` · [src/angerona/gui/pages.py:12427](../../src/angerona/gui/pages.py#L12427) |
| ✉  Test email | QPushButton | `SettingsDialog._tab_aria` | `self._aria_test_email` · [src/angerona/gui/pages.py:12428](../../src/angerona/gui/pages.py#L12428) |
| 📣  Test channel push | QPushButton | `SettingsDialog._tab_aria` | `self._aria_test_push` · [src/angerona/gui/pages.py:12429](../../src/angerona/gui/pages.py#L12429) |
| 💬  Test Teams creds | QPushButton | `SettingsDialog._tab_aria` | `self._aria_test_teams` · [src/angerona/gui/pages.py:12430](../../src/angerona/gui/pages.py#L12430) |
| Trust name | QPushButton | `SettingsDialog._tab_trusted_processes` | `self._trust_process_name` · [src/angerona/gui/pages.py:12601](../../src/angerona/gui/pages.py#L12601) |
| Browse executable… | QPushButton | `SettingsDialog._tab_trusted_processes` | `self._browse_trusted_process` · [src/angerona/gui/pages.py:12602](../../src/angerona/gui/pages.py#L12602) |
| Remove selected | QPushButton | `SettingsDialog._tab_trusted_processes` | `self._remove_trusted_process` · [src/angerona/gui/pages.py:12603](../../src/angerona/gui/pages.py#L12603) |
| Learn stable signed executables and suggest them for review | QCheckBox | `SettingsDialog._tab_trusted_processes` | [src/angerona/gui/pages.py:12614](../../src/angerona/gui/pages.py#L12614) |
| Refresh learned candidates | QPushButton | `SettingsDialog._tab_trusted_processes` | `self._refresh_process_baseline` · [src/angerona/gui/pages.py:12641](../../src/angerona/gui/pages.py#L12641) |
| Approve eligible candidate | QPushButton | `SettingsDialog._tab_trusted_processes` | `self._approve_process_baseline` · [src/angerona/gui/pages.py:12642](../../src/angerona/gui/pages.py#L12642) |
| Dismiss for 30 days | QPushButton | `SettingsDialog._tab_trusted_processes` | `self._dismiss_process_baseline` · [src/angerona/gui/pages.py:12643](../../src/angerona/gui/pages.py#L12643) |
| Reset learned state | QPushButton | `SettingsDialog._tab_trusted_processes` | `self._reset_process_baseline` · [src/angerona/gui/pages.py:12644](../../src/angerona/gui/pages.py#L12644) |
| Scan running processes | QPushButton | `SettingsDialog._tab_trusted_processes` | `self._scan_running_processes` · [src/angerona/gui/pages.py:12681](../../src/angerona/gui/pages.py#L12681) |
| Trust selected exact path | QPushButton | `SettingsDialog._tab_trusted_processes` | `self._trust_selected_process` · [src/angerona/gui/pages.py:12682](../../src/angerona/gui/pages.py#L12682) |
| Enable Mobile Response Bridge | QCheckBox | `SettingsDialog._tab_mobile` | `_lock` · [src/angerona/gui/pages.py:12946](../../src/angerona/gui/pages.py#L12946) |
| Browse… | QPushButton | `SettingsDialog._tab_mobile` | `self._browse_signal_cli` · [src/angerona/gui/pages.py:12965](../../src/angerona/gui/pages.py#L12965) |
| Save PIN and rearm remote commands… | QPushButton | `SettingsDialog._tab_mobile` | `self._save_mobile_pin` · [src/angerona/gui/pages.py:13011](../../src/angerona/gui/pages.py#L13011) |
| Save keys | QPushButton | `SettingsDialog._tab_apikeys` | `lambda: self._save_api_keys(notify=True)` · [src/angerona/gui/pages.py:13095](../../src/angerona/gui/pages.py#L13095) |
| ▲  Up | QPushButton | `SettingsDialog._tab_apikeys` | `lambda: self._move_ai_order(-1)` · [src/angerona/gui/pages.py:13139](../../src/angerona/gui/pages.py#L13139) |
| ▼  Down | QPushButton | `SettingsDialog._tab_apikeys` | `lambda: self._move_ai_order(1)` · [src/angerona/gui/pages.py:13139](../../src/angerona/gui/pages.py#L13139) |

## Patch center

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Refresh report / history | QPushButton | `AngeronaPatchDialog.__init__` | `self.refresh` · [src/angerona/gui/patch_center.py:94](../../src/angerona/gui/patch_center.py#L94) |
| Review selected control | QPushButton | `AngeronaPatchDialog.__init__` | `self._build_plan` · [src/angerona/gui/patch_center.py:95](../../src/angerona/gui/patch_center.py#L95) |
| Apply reviewed control | QPushButton | `AngeronaPatchDialog.__init__` | `self._apply` · [src/angerona/gui/patch_center.py:96](../../src/angerona/gui/patch_center.py#L96) |
| Retest native state | QPushButton | `AngeronaPatchDialog.__init__` | `lambda: self._attempt_action('retest')` · [src/angerona/gui/patch_center.py:97](../../src/angerona/gui/patch_center.py#L97) |
| Review rollback | QPushButton | `AngeronaPatchDialog.__init__` | `lambda: self._attempt_action('rollback')` · [src/angerona/gui/patch_center.py:98](../../src/angerona/gui/patch_center.py#L98) |
| Recover transaction | QPushButton | `AngeronaPatchDialog.__init__` | `lambda: self._attempt_action('recover')` · [src/angerona/gui/patch_center.py:99](../../src/angerona/gui/patch_center.py#L99) |
| Open source sandbox | QPushButton | `AngeronaPatchDialog.__init__` | `self._source` · [src/angerona/gui/patch_center.py:100](../../src/angerona/gui/patch_center.py#L100) |
| Close | QPushButton | `AngeronaPatchDialog.__init__` | `self.close` · [src/angerona/gui/patch_center.py:101](../../src/angerona/gui/patch_center.py#L101) |

## Prevention panel

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Inspect native policy | QPushButton | `PreventionPanel.__init__` | `self._refresh` · [src/angerona/gui/prevention_panel.py:95](../../src/angerona/gui/prevention_panel.py#L95) |
| Stage Logon audit plan | QPushButton | `PreventionPanel.__init__` | `self._prepare` · [src/angerona/gui/prevention_panel.py:96](../../src/angerona/gui/prevention_panel.py#L96) |
| Send approved plan | QPushButton | `PreventionPanel.__init__` | `self._apply` · [src/angerona/gui/prevention_panel.py:97](../../src/angerona/gui/prevention_panel.py#L97) |
| Copy exact plan | QPushButton | `PreventionPanel.__init__` | `self._copy` · [src/angerona/gui/prevention_panel.py:98](../../src/angerona/gui/prevention_panel.py#L98) |
| Stage recovery plan | QPushButton | `PreventionPanel.__init__` | `self._restore` · [src/angerona/gui/prevention_panel.py:110](../../src/angerona/gui/prevention_panel.py#L110) |

## Protection service console

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Refresh status | QPushButton | `ProtectionServiceConsole.__init__` | `lambda: self._request(manual=True)` · [src/angerona/gui/protection_service_console.py:309](../../src/angerona/gui/protection_service_console.py#L309) |
| Close console | QPushButton | `ProtectionServiceConsole.__init__` | `self.close` · [src/angerona/gui/protection_service_console.py:313](../../src/angerona/gui/protection_service_console.py#L313) |
| Run Angerona with administrator privileges | QCheckBox | `ProtectionServiceConsole._elevation_settings` | `self._request_operator_elevation` · [src/angerona/gui/protection_service_console.py:330](../../src/angerona/gui/protection_service_console.py#L330) |

## Recorder integrity controls

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Witness committed recorder history on an independent machine | QCheckBox | `RecorderIntegrityControls.__init__` | [src/angerona/gui/recorder_integrity_controls.py:42](../../src/angerona/gui/recorder_integrity_controls.py#L42) |
| Generated label or icon | QToolButton | `RecorderIntegrityControls.__init__` | `expand` · [src/angerona/gui/recorder_integrity_controls.py:51](../../src/angerona/gui/recorder_integrity_controls.py#L51) |
| Authority and its signing key are administered on another machine | QCheckBox | `RecorderIntegrityControls.__init__` | [src/angerona/gui/recorder_integrity_controls.py:61](../../src/angerona/gui/recorder_integrity_controls.py#L61) |
| Create or show this host's public enrollment key | QPushButton | `RecorderIntegrityControls.__init__` | `self._request_identity` · [src/angerona/gui/recorder_integrity_controls.py:97](../../src/angerona/gui/recorder_integrity_controls.py#L97) |

## Recovery panel

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Enroll public recovery authority | QPushButton | `RecoveryPanel.__init__` | `lambda: self._queue('queue_enroll_recovery_authority', self.signer_id.text().strip(), self.public_key.text().strip())` · [src/angerona/gui/recovery_panel.py:61](../../src/angerona/gui/recovery_panel.py#L61) |
| Import signed evidence | QPushButton | `RecoveryPanel.__init__` | `lambda: self._queue('queue_import_recovery_evidence', self.evidence.text().strip())` · [src/angerona/gui/recovery_panel.py:82](../../src/angerona/gui/recovery_panel.py#L82) |
| Test isolated restore | QPushButton | `RecoveryPanel.__init__` | `self._restore` · [src/angerona/gui/recovery_panel.py:85](../../src/angerona/gui/recovery_panel.py#L85) |
| Recheck actual restored bytes | QPushButton | `RecoveryPanel.__init__` | `self._recheck` · [src/angerona/gui/recovery_panel.py:88](../../src/angerona/gui/recovery_panel.py#L88) |
| Opt in to recurring tests while this guard runs | QCheckBox | `RecoveryPanel.__init__` | [src/angerona/gui/recovery_panel.py:93](../../src/angerona/gui/recovery_panel.py#L93) |
| Apply recurring-test choice | QPushButton | `RecoveryPanel.__init__` | `lambda: self._queue('queue_recovery_schedule', self.recurring.isChecked(), self.interval.value())` · [src/angerona/gui/recovery_panel.py:100](../../src/angerona/gui/recovery_panel.py#L100) |
| Choose… | QPushButton | `RecoveryPanel._path_row` | `select` · [src/angerona/gui/recovery_panel.py:136](../../src/angerona/gui/recovery_panel.py#L136) |

## Red team app

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Close | QPushButton | `_run_qt.Host.receive` | `view.close` · [src/angerona/gui/red_team_app.py:356](../../src/angerona/gui/red_team_app.py#L356) |

## Red team bridge

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Retry tool | QPushButton | `RedTeamBridge._review_startup_failure.build` | `lambda: self._retry_startup_owner(window._startup_owner)` · [src/angerona/gui/red_team_bridge.py:1431](../../src/angerona/gui/red_team_bridge.py#L1431) |
| Close | QPushButton | `RedTeamBridge._review_startup_failure.build` | `window.close` · [src/angerona/gui/red_team_bridge.py:1433](../../src/angerona/gui/red_team_bridge.py#L1433) |

## Red team console

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| ▶  Run | Tab | `RedTeamConsole.__init__` | [src/angerona/gui/red_team_console.py:521](../../src/angerona/gui/red_team_console.py#L521) |
| 🕑  History | Tab | `RedTeamConsole.__init__` | [src/angerona/gui/red_team_console.py:522](../../src/angerona/gui/red_team_console.py#L522) |
| 🛰  Device Security Lab | Tab | `RedTeamConsole.__init__` | [src/angerona/gui/red_team_console.py:523](../../src/angerona/gui/red_team_console.py#L523) |
| 🧪  Sandbox Editor | Tab | `RedTeamConsole.__init__` | [src/angerona/gui/red_team_console.py:524](../../src/angerona/gui/red_team_console.py#L524) |
| GitHub Tools | Tab | `RedTeamConsole.__init__` | [src/angerona/gui/red_team_console.py:527](../../src/angerona/gui/red_team_console.py#L527) |
| Shark — noisy commodity-malware chain | QCheckBox | `RedTeamConsole._build_run_tab` | [src/angerona/gui/red_team_console.py:704](../../src/angerona/gui/red_team_console.py#L704) |
| APT Red Team — quiet adversary campaign | QCheckBox | `RedTeamConsole._build_run_tab` | [src/angerona/gui/red_team_console.py:708](../../src/angerona/gui/red_team_console.py#L708) |
| Comprehensive safe catalog — 37 authenticated detector contracts | QCheckBox | `RedTeamConsole._build_run_tab` | [src/angerona/gui/red_team_console.py:716](../../src/angerona/gui/red_team_console.py#L716) |
| Campaign mode — follow kill-chain order | QCheckBox | `RedTeamConsole._build_run_tab` | [src/angerona/gui/red_team_console.py:742](../../src/angerona/gui/red_team_console.py#L742) |
| Browse… | QPushButton | `RedTeamConsole._build_run_tab` | `self._browse` · [src/angerona/gui/red_team_console.py:774](../../src/angerona/gui/red_team_console.py#L774) |
| Analogy coaching (Flight Instructor) — explain each step in plain English while it runs | QCheckBox | `RedTeamConsole._build_run_tab` | [src/angerona/gui/red_team_console.py:803](../../src/angerona/gui/red_team_console.py#L803) |
| Auto-contain detected markers during the run | QCheckBox | `RedTeamConsole._build_run_tab` | [src/angerona/gui/red_team_console.py:807](../../src/angerona/gui/red_team_console.py#L807) |
| Refresh containment readiness | QPushButton | `RedTeamConsole._build_run_tab` | `self._refresh_response_readiness` · [src/angerona/gui/red_team_console.py:828](../../src/angerona/gui/red_team_console.py#L828) |
| ▶  Launch simulation | QPushButton | `RedTeamConsole._build_run_tab` | `self._launch` · [src/angerona/gui/red_team_console.py:946](../../src/angerona/gui/red_team_console.py#L946) |
| ■  Stop & clean | QPushButton | `RedTeamConsole._build_run_tab` | `self._stop` · [src/angerona/gui/red_team_console.py:950](../../src/angerona/gui/red_team_console.py#L950) |
| ↻ Refresh | QPushButton | `RedTeamConsole._build_history_tab` | `self._load_history` · [src/angerona/gui/red_team_console.py:1729](../../src/angerona/gui/red_team_console.py#L1729) |
| 📂 Open folder | QPushButton | `RedTeamConsole._build_history_tab` | `self._open_history_folder` · [src/angerona/gui/red_team_console.py:1730](../../src/angerona/gui/red_team_console.py#L1730) |
| I own this device or have explicit permission to assess it | QCheckBox | `RedTeamConsole._build_device_lab_tab` | [src/angerona/gui/red_team_console.py:1950](../../src/angerona/gui/red_team_console.py#L1950) |
| Generated label or icon | QCheckBox | `RedTeamConsole._build_device_lab_tab` | [src/angerona/gui/red_team_console.py:1964](../../src/angerona/gui/red_team_console.py#L1964) |
| ➕  Create enrollment | QPushButton | `RedTeamConsole._build_device_lab_tab` | `self._create_device_enrollment` · [src/angerona/gui/red_team_console.py:1971](../../src/angerona/gui/red_team_console.py#L1971) |
| ↻  Refresh | QPushButton | `RedTeamConsole._build_device_lab_tab` | `self._refresh_device_enrollments` · [src/angerona/gui/red_team_console.py:1973](../../src/angerona/gui/red_team_console.py#L1973) |
| 🔐  Confirm companion | QPushButton | `RedTeamConsole._build_device_lab_tab` | `self._confirm_device_enrollment` · [src/angerona/gui/red_team_console.py:1994](../../src/angerona/gui/red_team_console.py#L1994) |
| 📤  Export challenge | QPushButton | `RedTeamConsole._build_device_lab_tab` | `self._export_device_challenge` · [src/angerona/gui/red_team_console.py:1996](../../src/angerona/gui/red_team_console.py#L1996) |
| 📥  Import response | QPushButton | `RedTeamConsole._build_device_lab_tab` | `self._import_device_pairing_response` · [src/angerona/gui/red_team_console.py:1998](../../src/angerona/gui/red_team_console.py#L1998) |
| 🖥  Inspect this computer | QPushButton | `RedTeamConsole._build_device_lab_tab` | `self._inspect_local_device` · [src/angerona/gui/red_team_console.py:2035](../../src/angerona/gui/red_team_console.py#L2035) |
| 📥  Import signed device report | QPushButton | `RedTeamConsole._build_device_lab_tab` | `self._import_device_evidence` · [src/angerona/gui/red_team_console.py:2037](../../src/angerona/gui/red_team_console.py#L2037) |
| 📤  Export findings | QPushButton | `RedTeamConsole._build_device_lab_tab` | `self._export_device_report` · [src/angerona/gui/red_team_console.py:2039](../../src/angerona/gui/red_team_console.py#L2039) |
| 💾  Save working copy | QPushButton | `RedTeamConsole._build_editor_tab` | `self._save_editor` · [src/angerona/gui/red_team_console.py:2362](../../src/angerona/gui/red_team_console.py#L2362) |
| ↻  Reload saved copy | QPushButton | `RedTeamConsole._build_editor_tab` | `self._reload_editor` · [src/angerona/gui/red_team_console.py:2364](../../src/angerona/gui/red_team_console.py#L2364) |
| ↩  Roll back copy | QPushButton | `RedTeamConsole._build_editor_tab` | `self._rollback_editor` · [src/angerona/gui/red_team_console.py:2366](../../src/angerona/gui/red_team_console.py#L2366) |
| Close | QPushButton | `RedTeamConsole._open_stage_detail` | `dialog.close` · [src/angerona/gui/red_team_console.py:2518](../../src/angerona/gui/red_team_console.py#L2518) |

## Resolve center

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| ‹ Previous | QPushButton | `ResolveCenter.__init__` | `lambda: self._change_page(-1)` · [src/angerona/gui/resolve_center.py:211](../../src/angerona/gui/resolve_center.py#L211) |
| Next › | QPushButton | `ResolveCenter.__init__` | `lambda: self._change_page(1)` · [src/angerona/gui/resolve_center.py:218](../../src/angerona/gui/resolve_center.py#L218) |
| Detail | QPushButton | `ResolveCenter.__init__` | `lambda: self._act_selected(self._detail)` · [src/angerona/gui/resolve_center.py:222](../../src/angerona/gui/resolve_center.py#L222) |
| Allow | QPushButton | `ResolveCenter.__init__` | `lambda: self._act_selected(self._allow)` · [src/angerona/gui/resolve_center.py:224](../../src/angerona/gui/resolve_center.py#L224) |
| Block | QPushButton | `ResolveCenter.__init__` | `lambda: self._act_selected(self._block)` · [src/angerona/gui/resolve_center.py:227](../../src/angerona/gui/resolve_center.py#L227) |
| Ignore | QPushButton | `ResolveCenter.__init__` | `lambda: self._act_selected(self._ignore)` · [src/angerona/gui/resolve_center.py:229](../../src/angerona/gui/resolve_center.py#L229) |
| 🔕  Ignore all active | QPushButton | `ResolveCenter.__init__` | `self._ignore_all_shown` · [src/angerona/gui/resolve_center.py:231](../../src/angerona/gui/resolve_center.py#L231) |
| Ignored… | QPushButton | `ResolveCenter.__init__` | `self._show_ignored` · [src/angerona/gui/resolve_center.py:237](../../src/angerona/gui/resolve_center.py#L237) |
| Refresh | QPushButton | `ResolveCenter.__init__` | `self._reload` · [src/angerona/gui/resolve_center.py:240](../../src/angerona/gui/resolve_center.py#L240) |
| Close | QPushButton | `ResolveCenter.__init__` | `self.close` · [src/angerona/gui/resolve_center.py:241](../../src/angerona/gui/resolve_center.py#L241) |
| Generated label or icon | QPushButton | `ResolveCenter._btn` | `slot` · [src/angerona/gui/resolve_center.py:438](../../src/angerona/gui/resolve_center.py#L438) |
| Close | QPushButton | `ResolveCenter._show_ignored` | `dlg.close` · [src/angerona/gui/resolve_center.py:541](../../src/angerona/gui/resolve_center.py#L541) |

## Response status

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Refresh response status | QPushButton | `ResponseStatusPanel.__init__` | `self.refresh` · [src/angerona/gui/response_status.py:78](../../src/angerona/gui/response_status.py#L78) |

## Rules playbooks

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Runtime settings | QPushButton | `RulesPlaybooksPanel.__init__` | `lambda _checked=False: open_settings()` · [src/angerona/gui/rules_playbooks.py:114](../../src/angerona/gui/rules_playbooks.py#L114) |
| Fetch catalog | QPushButton | `RulesPlaybooksPanel.__init__` | `self._discover` · [src/angerona/gui/rules_playbooks.py:137](../../src/angerona/gui/rules_playbooks.py#L137) |
| Review source | QPushButton | `RulesPlaybooksPanel.__init__` | `lambda: self._open_source_review() if callable(self._open_source_review) else None` · [src/angerona/gui/rules_playbooks.py:138](../../src/angerona/gui/rules_playbooks.py#L138) |
| Select compatible | QPushButton | `RulesPlaybooksPanel.__init__` | `lambda: self._check_candidates(True)` · [src/angerona/gui/rules_playbooks.py:154](../../src/angerona/gui/rules_playbooks.py#L154) |
| Clear selection | QPushButton | `RulesPlaybooksPanel.__init__` | `lambda: self._check_candidates(False)` · [src/angerona/gui/rules_playbooks.py:155](../../src/angerona/gui/rules_playbooks.py#L155) |
| Install checked | QPushButton | `RulesPlaybooksPanel.__init__` | `self._install` · [src/angerona/gui/rules_playbooks.py:156](../../src/angerona/gui/rules_playbooks.py#L156) |
| Sources | Tab | `RulesPlaybooksPanel.__init__` | [src/angerona/gui/rules_playbooks.py:164](../../src/angerona/gui/rules_playbooks.py#L164) |
| Create draft | QPushButton | `RulesPlaybooksPanel.__init__` | `self._create` · [src/angerona/gui/rules_playbooks.py:174](../../src/angerona/gui/rules_playbooks.py#L174) |
| Save draft | QPushButton | `RulesPlaybooksPanel.__init__` | `self._save` · [src/angerona/gui/rules_playbooks.py:202](../../src/angerona/gui/rules_playbooks.py#L202) |
| Validate | QPushButton | `RulesPlaybooksPanel.__init__` | [src/angerona/gui/rules_playbooks.py:203](../../src/angerona/gui/rules_playbooks.py#L203) |
| Sample test | QPushButton | `RulesPlaybooksPanel.__init__` | [src/angerona/gui/rules_playbooks.py:204](../../src/angerona/gui/rules_playbooks.py#L204) |
| Diff | QPushButton | `RulesPlaybooksPanel.__init__` | [src/angerona/gui/rules_playbooks.py:205](../../src/angerona/gui/rules_playbooks.py#L205) |
| Activate validated | QPushButton | `RulesPlaybooksPanel.__init__` | [src/angerona/gui/rules_playbooks.py:206](../../src/angerona/gui/rules_playbooks.py#L206) |
| Disable | QPushButton | `RulesPlaybooksPanel.__init__` | [src/angerona/gui/rules_playbooks.py:207](../../src/angerona/gui/rules_playbooks.py#L207) |
| Rollback | QPushButton | `RulesPlaybooksPanel.__init__` | [src/angerona/gui/rules_playbooks.py:208](../../src/angerona/gui/rules_playbooks.py#L208) |
| Drafts | Tab | `RulesPlaybooksPanel.__init__` | [src/angerona/gui/rules_playbooks.py:213](../../src/angerona/gui/rules_playbooks.py#L213) |
| Tests & records | Tab | `RulesPlaybooksPanel.__init__` | [src/angerona/gui/rules_playbooks.py:227](../../src/angerona/gui/rules_playbooks.py#L227) |
| Refresh | QPushButton | `RulesPlaybooksPanel.__init__` | `self.refresh` · [src/angerona/gui/rules_playbooks.py:232](../../src/angerona/gui/rules_playbooks.py#L232) |
| Credits / licenses | QPushButton | `RulesPlaybooksPanel.__init__` | `lambda: self._start('credits', lambda _op, _progress: library.credits())` · [src/angerona/gui/rules_playbooks.py:233](../../src/angerona/gui/rules_playbooks.py#L233) |
| DetectionForge | QPushButton | `RulesPlaybooksPanel.__init__` | `lambda: self._open_forge() if callable(self._open_forge) else None` · [src/angerona/gui/rules_playbooks.py:234](../../src/angerona/gui/rules_playbooks.py#L234) |
| Cancel action | QPushButton | `RulesPlaybooksPanel.__init__` | `self.cancel` · [src/angerona/gui/rules_playbooks.py:236](../../src/angerona/gui/rules_playbooks.py#L236) |
| Preview JSON in technical editor | QPushButton | `RulesPlaybooksPanel._build_strategy` | `self._preview_strategy` · [src/angerona/gui/rules_playbooks.py:321](../../src/angerona/gui/rules_playbooks.py#L321) |
| Create guided SOAR draft | QPushButton | `RulesPlaybooksPanel._build_strategy` | `self._create_strategy` · [src/angerona/gui/rules_playbooks.py:322](../../src/angerona/gui/rules_playbooks.py#L322) |
| Generated label or icon | QToolButton | `RulesPlaybooksPanel._build_strategy` | `self.definitions.setVisible` · [src/angerona/gui/rules_playbooks.py:326](../../src/angerona/gui/rules_playbooks.py#L326) |

## Sandbox editor

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Close | QPushButton | `HistoryDialog.__init__` | `self.close` · [src/angerona/gui/sandbox_editor.py:166](../../src/angerona/gui/sandbox_editor.py#L166) |
| Next | QPushButton | `SandboxEditor._build_ui` | `lambda: self._find_next(True)` · [src/angerona/gui/sandbox_editor.py:265](../../src/angerona/gui/sandbox_editor.py#L265) |
| Prev | QPushButton | `SandboxEditor._build_ui` | `lambda: self._find_next(False)` · [src/angerona/gui/sandbox_editor.py:265](../../src/angerona/gui/sandbox_editor.py#L265) |
| Generated label or icon | QPushButton | `SandboxEditor._build_ui` | `slot` · [src/angerona/gui/sandbox_editor.py:303](../../src/angerona/gui/sandbox_editor.py#L303) |
| Exit Sandbox | QPushButton | `SandboxEditor._build_ui` | `self.close` · [src/angerona/gui/sandbox_editor.py:307](../../src/angerona/gui/sandbox_editor.py#L307) |

## Scan center

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Cancel case link | QPushButton | `ScanCenterPanel.__init__` | `self._dismiss_case_scan` · [src/angerona/gui/scan_center.py:191](../../src/angerona/gui/scan_center.py#L191) |
| Browse… | QPushButton | `ScanCenterPanel.__init__` | `self._browse` · [src/angerona/gui/scan_center.py:206](../../src/angerona/gui/scan_center.py#L206) |
| Also request a Microsoft Defender custom scan (Windows only) | QCheckBox | `ScanCenterPanel.__init__` | [src/angerona/gui/scan_center.py:210](../../src/angerona/gui/scan_center.py#L210) |
| 📁  Scan selected folder / drive | QPushButton | `ScanCenterPanel.__init__` | `self._scan_selected_path` · [src/angerona/gui/scan_center.py:223](../../src/angerona/gui/scan_center.py#L223) |
| ⚡  Microsoft Defender quick scan | QPushButton | `ScanCenterPanel.__init__` | `self._defender_quick_scan` · [src/angerona/gui/scan_center.py:225](../../src/angerona/gui/scan_center.py#L225) |
| 🎐  Audit local listening ports | QPushButton | `ScanCenterPanel.__init__` | `self._audit_ports` · [src/angerona/gui/scan_center.py:227](../../src/angerona/gui/scan_center.py#L227) |
| 📡  Review local network posture | QPushButton | `ScanCenterPanel.__init__` | `self._audit_network` · [src/angerona/gui/scan_center.py:229](../../src/angerona/gui/scan_center.py#L229) |
| ■  Stop scan | QPushButton | `ScanCenterPanel.__init__` | `self._cancel` · [src/angerona/gui/scan_center.py:231](../../src/angerona/gui/scan_center.py#L231) |
| 📤  Export report | QPushButton | `ScanCenterPanel.__init__` | `self._export` · [src/angerona/gui/scan_center.py:302](../../src/angerona/gui/scan_center.py#L302) |
| Auto-scan on verified alerts | QCheckBox | `ScanCenterPanel._setup_auto_scan` | `self._toggle_auto_scan` · [src/angerona/gui/scan_center.py:449](../../src/angerona/gui/scan_center.py#L449) |
| Include selected path this session | QCheckBox | `ScanCenterPanel._setup_auto_scan` | `self._toggle_auto_path` · [src/angerona/gui/scan_center.py:458](../../src/angerona/gui/scan_center.py#L458) |
| View latest auto-scan | QPushButton | `ScanCenterPanel._setup_auto_scan` | `self._show_automatic_report` · [src/angerona/gui/scan_center.py:475](../../src/angerona/gui/scan_center.py#L475) |

## Selftest results

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Generated label | Tab | `SelfTestResultsDialog.__init__` | [src/angerona/gui/selftest_results.py:90](../../src/angerona/gui/selftest_results.py#L90) |
| Open module details | QPushButton | `SelfTestResultsDialog.__init__` | `lambda: self.module_requested.emit(self.modules.currentData())` · [src/angerona/gui/selftest_results.py:99](../../src/angerona/gui/selftest_results.py#L99) |
| Test selected module | QPushButton | `SelfTestResultsDialog.__init__` | `self._retry_module` · [src/angerona/gui/selftest_results.py:101](../../src/angerona/gui/selftest_results.py#L101) |
| Recover selected worker | QPushButton | `SelfTestResultsDialog.__init__` | `self._restart_module` · [src/angerona/gui/selftest_results.py:103](../../src/angerona/gui/selftest_results.py#L103) |
| Module checks | Tab | `SelfTestResultsDialog.__init__` | [src/angerona/gui/selftest_results.py:113](../../src/angerona/gui/selftest_results.py#L113) |
| Full report | Tab | `SelfTestResultsDialog.__init__` | [src/angerona/gui/selftest_results.py:117](../../src/angerona/gui/selftest_results.py#L117) |
| I approve recovery for the eligible workers listed in this report. | QCheckBox | `SelfTestResultsDialog.__init__` | `self._update_module_controls` · [src/angerona/gui/selftest_results.py:122](../../src/angerona/gui/selftest_results.py#L122) |
| Copy report | QPushButton | `SelfTestResultsDialog.__init__` | `lambda: QApplication.clipboard().setText(self._report)` · [src/angerona/gui/selftest_results.py:127](../../src/angerona/gui/selftest_results.py#L127) |
| Restart approved modules | QPushButton | `SelfTestResultsDialog.__init__` | `self._restart` · [src/angerona/gui/selftest_results.py:129](../../src/angerona/gui/selftest_results.py#L129) |
| Run self-test again | QPushButton | `SelfTestResultsDialog.__init__` | `self._retry` · [src/angerona/gui/selftest_results.py:135](../../src/angerona/gui/selftest_results.py#L135) |
| Close | QPushButton | `SelfTestResultsDialog.__init__` | `self.close` · [src/angerona/gui/selftest_results.py:137](../../src/angerona/gui/selftest_results.py#L137) |

## Selftest settings

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Run selected test | QPushButton | `SelfTestSettingsPanel.__init__` | `lambda: self._start([self.modules.currentText()])` · [src/angerona/gui/selftest_settings.py:59](../../src/angerona/gui/selftest_settings.py#L59) |
| Run all tests | QPushButton | `SelfTestSettingsPanel.__init__` | `lambda: self._start(None)` · [src/angerona/gui/selftest_settings.py:62](../../src/angerona/gui/selftest_settings.py#L62) |
| Automatically recover this module after a confirmed worker fault | QCheckBox | `SelfTestSettingsPanel.__init__` | `self._set_recovery` · [src/angerona/gui/selftest_settings.py:82](../../src/angerona/gui/selftest_settings.py#L82) |
| View test code | QPushButton | `SelfTestSettingsPanel.__init__` | `self._show_source` · [src/angerona/gui/selftest_settings.py:89](../../src/angerona/gui/selftest_settings.py#L89) |
| Edit sandbox copy | QPushButton | `SelfTestSettingsPanel.__init__` | `self._open_sandbox` · [src/angerona/gui/selftest_settings.py:91](../../src/angerona/gui/selftest_settings.py#L91) |
| Open repository source | QPushButton | `SelfTestSettingsPanel.__init__` | `self._open_repository` · [src/angerona/gui/selftest_settings.py:93](../../src/angerona/gui/selftest_settings.py#L93) |

## Sentinel lens

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Import local logs… | QPushButton | `SentinelLensDialog.__init__` | `self._import_logs` · [src/angerona/gui/sentinel_lens.py:271](../../src/angerona/gui/sentinel_lens.py#L271) |
| Refresh graph | QPushButton | `SentinelLensDialog.__init__` | `lambda: self.refresh(force=True, user_requested=True)` · [src/angerona/gui/sentinel_lens.py:273](../../src/angerona/gui/sentinel_lens.py#L273) |
| Fit graph | QPushButton | `SentinelLensDialog.__init__` | `self._fit` · [src/angerona/gui/sentinel_lens.py:275](../../src/angerona/gui/sentinel_lens.py#L275) |
| Explain selection with strict loopback local AI | QPushButton | `SentinelLensDialog.__init__` | `self._ask_local_ai` · [src/angerona/gui/sentinel_lens.py:312](../../src/angerona/gui/sentinel_lens.py#L312) |
| Close | QPushButton | `SentinelLensDialog.__init__` | `self.close` · [src/angerona/gui/sentinel_lens.py:351](../../src/angerona/gui/sentinel_lens.py#L351) |

## Setup wizard

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| ← Back | QPushButton | `SetupWizard.__init__` | `lambda: self._go(-1)` · [src/angerona/gui/setup_wizard.py:1211](../../src/angerona/gui/setup_wizard.py#L1211) |
| Skip | QPushButton | `SetupWizard.__init__` | `lambda: self._go(+1)` · [src/angerona/gui/setup_wizard.py:1212](../../src/angerona/gui/setup_wizard.py#L1212) |
| Next → | QPushButton | `SetupWizard.__init__` | `lambda: self._go(+1)` · [src/angerona/gui/setup_wizard.py:1213](../../src/angerona/gui/setup_wizard.py#L1213) |
| Generated label or icon | QCheckBox | `SetupWizard._make_field` | [src/angerona/gui/setup_wizard.py:1270](../../src/angerona/gui/setup_wizard.py#L1270) |
| Generated label or icon | QPushButton | `SetupWizard._make_field` | `lambda _checked=False, action=field.key: self._do_action(action)` · [src/angerona/gui/setup_wizard.py:1352](../../src/angerona/gui/setup_wizard.py#L1352) |

## Simulation diagnostics

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Refresh verified report | QPushButton | `SimulationDiagnosticsPanel.__init__` | `self.refresh_diagnostics` · [src/angerona/gui/simulation_diagnostics.py:291](../../src/angerona/gui/simulation_diagnostics.py#L291) |
| Copy full diagnostics JSON | QPushButton | `SimulationDiagnosticsPanel.__init__` | `self.copy_json` · [src/angerona/gui/simulation_diagnostics.py:320](../../src/angerona/gui/simulation_diagnostics.py#L320) |
| Export full JSON… | QPushButton | `SimulationDiagnosticsPanel.__init__` | `self.export_json` · [src/angerona/gui/simulation_diagnostics.py:323](../../src/angerona/gui/simulation_diagnostics.py#L323) |
| Open fix review… | QPushButton | `SimulationDiagnosticsPanel.__init__` | `self.review_selected_fix` · [src/angerona/gui/simulation_diagnostics.py:326](../../src/angerona/gui/simulation_diagnostics.py#L326) |
| Close | QPushButton | `SimulationDiagnosticsPanel.__init__` | `self.close` · [src/angerona/gui/simulation_diagnostics.py:330](../../src/angerona/gui/simulation_diagnostics.py#L330) |

## Spyware guard page

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Spyware Scan | QPushButton | `SpywareGuardPage.__init__` | `self._request_scan` · [src/angerona/gui/spyware_guard_page.py:251](../../src/angerona/gui/spyware_guard_page.py#L251) |
| Zero-Breach | Tab | `SpywareGuardPage.__init__` | [src/angerona/gui/spyware_guard_page.py:277](../../src/angerona/gui/spyware_guard_page.py#L277) |
| Mini Scanner | Tab | `SpywareGuardPage.__init__` | [src/angerona/gui/spyware_guard_page.py:280](../../src/angerona/gui/spyware_guard_page.py#L280) |
| News offline · enable research network access in Policy / Beacon. | QPushButton | `SpywareGuardPage._build_news_strip` | `self._open_news_details` · [src/angerona/gui/spyware_guard_page.py:323](../../src/angerona/gui/spyware_guard_page.py#L323) |
| Generated label or icon | QPushButton | `SpywareGuardPage._build_news_strip` | `self._open_news_article` · [src/angerona/gui/spyware_guard_page.py:337](../../src/angerona/gui/spyware_guard_page.py#L337) |
| Pause | QPushButton | `SpywareGuardPage._build_news_strip` | `self._pause_news` · [src/angerona/gui/spyware_guard_page.py:343](../../src/angerona/gui/spyware_guard_page.py#L343) |
| Refresh | QPushButton | `SpywareGuardPage._build_news_strip` | `self._request_news_refresh` · [src/angerona/gui/spyware_guard_page.py:350](../../src/angerona/gui/spyware_guard_page.py#L350) |
| News settings | QPushButton | `SpywareGuardPage._build_news_strip` | `self._open_news_settings` · [src/angerona/gui/spyware_guard_page.py:356](../../src/angerona/gui/spyware_guard_page.py#L356) |
| Feed details | QPushButton | `SpywareGuardPage._build_news_strip` | `feed_details.setVisible` · [src/angerona/gui/spyware_guard_page.py:369](../../src/angerona/gui/spyware_guard_page.py#L369) |
| Open source in browser | QPushButton | `SpywareGuardPage._open_news_details` | `lambda: self._open_news_url(source_button.property('news_item'))` · [src/angerona/gui/spyware_guard_page.py:654](../../src/angerona/gui/spyware_guard_page.py#L654) |
| Close | QPushButton | `SpywareGuardPage._open_news_details` | `dialog.close` · [src/angerona/gui/spyware_guard_page.py:657](../../src/angerona/gui/spyware_guard_page.py#L657) |
| Recent hits | Tab | `SpywareGuardPage._build_dashboard` | [src/angerona/gui/spyware_guard_page.py:701](../../src/angerona/gui/spyware_guard_page.py#L701) |
| Isolations / response | Tab | `SpywareGuardPage._build_dashboard` | [src/angerona/gui/spyware_guard_page.py:702](../../src/angerona/gui/spyware_guard_page.py#L702) |
| Coverage | Tab | `SpywareGuardPage._build_dashboard` | [src/angerona/gui/spyware_guard_page.py:707](../../src/angerona/gui/spyware_guard_page.py#L707) |
| Dashboard | Tab | `SpywareGuardPage._build_dashboard` | [src/angerona/gui/spyware_guard_page.py:716](../../src/angerona/gui/spyware_guard_page.py#L716) |
| Import definitions… | QPushButton | `SpywareGuardPage._build_definitions` | `self._import_definitions` · [src/angerona/gui/spyware_guard_page.py:739](../../src/angerona/gui/spyware_guard_page.py#L739) |
| Activate imported pack | QPushButton | `SpywareGuardPage._build_definitions` | `self._activate_definitions` · [src/angerona/gui/spyware_guard_page.py:740](../../src/angerona/gui/spyware_guard_page.py#L740) |
| Roll back to previous pack | QPushButton | `SpywareGuardPage._build_definitions` | `self._rollback_definitions` · [src/angerona/gui/spyware_guard_page.py:741](../../src/angerona/gui/spyware_guard_page.py#L741) |
| Definitions | Tab | `SpywareGuardPage._build_definitions` | [src/angerona/gui/spyware_guard_page.py:755](../../src/angerona/gui/spyware_guard_page.py#L755) |
| Generated label or icon | QCheckBox | `SpywareGuardPage._build_settings` | `self._mark_settings_dirty` · [src/angerona/gui/spyware_guard_page.py:854](../../src/angerona/gui/spyware_guard_page.py#L854) |
| Configure notification channel… | QPushButton | `SpywareGuardPage._build_settings` | `lambda: self.settings_requested.emit('ARIA')` · [src/angerona/gui/spyware_guard_page.py:875](../../src/angerona/gui/spyware_guard_page.py#L875) |
| Configure Signal destination… | QPushButton | `SpywareGuardPage._build_settings` | `lambda: self.settings_requested.emit('Mobile Integration')` · [src/angerona/gui/spyware_guard_page.py:877](../../src/angerona/gui/spyware_guard_page.py#L877) |
| Apply SpywareGuard settings | QPushButton | `SpywareGuardPage._build_settings` | `self._save_settings` · [src/angerona/gui/spyware_guard_page.py:883](../../src/angerona/gui/spyware_guard_page.py#L883) |
| Policy / Beacon | Tab | `SpywareGuardPage._build_settings` | [src/angerona/gui/spyware_guard_page.py:887](../../src/angerona/gui/spyware_guard_page.py#L887) |
| Fetch & extract | QPushButton | `SpywareGuardPage._build_research` | `self._queue_report` · [src/angerona/gui/spyware_guard_page.py:901](../../src/angerona/gui/spyware_guard_page.py#L901) |
| Research sources | Tab | `SpywareGuardPage._build_research` | [src/angerona/gui/spyware_guard_page.py:909](../../src/angerona/gui/spyware_guard_page.py#L909) |
| Extracted indicators | Tab | `SpywareGuardPage._build_research` | [src/angerona/gui/spyware_guard_page.py:910](../../src/angerona/gui/spyware_guard_page.py#L910) |
| Approve selected indicator | QPushButton | `SpywareGuardPage._build_research` | `lambda: self._review_indicator(True)` · [src/angerona/gui/spyware_guard_page.py:912](../../src/angerona/gui/spyware_guard_page.py#L912) |
| Deactivate selected indicator | QPushButton | `SpywareGuardPage._build_research` | `lambda: self._review_indicator(False)` · [src/angerona/gui/spyware_guard_page.py:913](../../src/angerona/gui/spyware_guard_page.py#L913) |
| Stage YARA / Sigma / NDR candidates | QPushButton | `SpywareGuardPage._build_research` | `self._queue_rule_export` · [src/angerona/gui/spyware_guard_page.py:917](../../src/angerona/gui/spyware_guard_page.py#L917) |
| Research / Rules | Tab | `SpywareGuardPage._build_research` | [src/angerona/gui/spyware_guard_page.py:921](../../src/angerona/gui/spyware_guard_page.py#L921) |
| Run offline rehearsal | QPushButton | `SpywareGuardPage._build_sandbox` | `self._run_sandbox` · [src/angerona/gui/spyware_guard_page.py:937](../../src/angerona/gui/spyware_guard_page.py#L937) |
| Open source Analysis Lab… | QPushButton | `SpywareGuardPage._build_sandbox` | `self._open_analysis_lab` · [src/angerona/gui/spyware_guard_page.py:945](../../src/angerona/gui/spyware_guard_page.py#L945) |
| Sandbox | Tab | `SpywareGuardPage._build_sandbox` | [src/angerona/gui/spyware_guard_page.py:952](../../src/angerona/gui/spyware_guard_page.py#L952) |
| Open primary research source in browser | QPushButton | `SpywareGuardPage._build_guide` | `self._open_guide_source` · [src/angerona/gui/spyware_guard_page.py:967](../../src/angerona/gui/spyware_guard_page.py#L967) |
| Field Guide | Tab | `SpywareGuardPage._build_guide` | [src/angerona/gui/spyware_guard_page.py:971](../../src/angerona/gui/spyware_guard_page.py#L971) |

## Stop controls

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Unlock the controls and keep Angerona running. | QCheckBox | `StopControlsDialog.__init__` | `self._sync_unlock` · [src/angerona/gui/stop_controls.py:140](../../src/angerona/gui/stop_controls.py#L140) |
| Generated label or icon | QCheckBox | `StopControlsDialog.__init__` | `self._confirmation_changed` · [src/angerona/gui/stop_controls.py:142](../../src/angerona/gui/stop_controls.py#L142) |
| Generated label or icon | QPushButton | `StopControlsDialog.__init__` | `self._lock` · [src/angerona/gui/stop_controls.py:148](../../src/angerona/gui/stop_controls.py#L148) |
| Generated label or icon | QPushButton | `StopControlsDialog.__init__` | `self._request_stop` · [src/angerona/gui/stop_controls.py:149](../../src/angerona/gui/stop_controls.py#L149) |
| Cancel | QPushButton | `StopControlsDialog.__init__` | `self.reject` · [src/angerona/gui/stop_controls.py:152](../../src/angerona/gui/stop_controls.py#L152) |

## Storage controls

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Allow bounded recovery copies | QCheckBox | `StorageControls.__init__` | [src/angerona/gui/storage_controls.py:195](../../src/angerona/gui/storage_controls.py#L195) |
| Also request automatic Windows shadow copies (advanced) | QCheckBox | `StorageControls.__init__` | [src/angerona/gui/storage_controls.py:212](../../src/angerona/gui/storage_controls.py#L212) |
| Block new recovery data | QPushButton | `StorageControls.__init__` | `self._block` · [src/angerona/gui/storage_controls.py:227](../../src/angerona/gui/storage_controls.py#L227) |
| Delete recovery copies… | QPushButton | `StorageControls.__init__` | `self._delete` · [src/angerona/gui/storage_controls.py:228](../../src/angerona/gui/storage_controls.py#L228) |

## Suite map

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Animate observed flow | QCheckBox | `SuiteMapDialog.__init__` | `self._animate` · [src/angerona/gui/suite_map.py:277](../../src/angerona/gui/suite_map.py#L277) |
| Reset view | QPushButton | `SuiteMapDialog.__init__` | `self.canvas.reset_view` · [src/angerona/gui/suite_map.py:280](../../src/angerona/gui/suite_map.py#L280) |
| Take me there | QPushButton | `SuiteMapDialog.__init__` | `self._navigate` · [src/angerona/gui/suite_map.py:297](../../src/angerona/gui/suite_map.py#L297) |

## Telemetry storage controls

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Block new telemetry event storage | QCheckBox | `TelemetryStorageControls.__init__` | [src/angerona/gui/telemetry_storage_controls.py:129](../../src/angerona/gui/telemetry_storage_controls.py#L129) |
| Generated label or icon | QToolButton | `TelemetryStorageControls.__init__` | `panel.setVisible`, `lambda enabled: toggle.setArrowType(Qt.DownArrow if enabled else Qt.RightArrow)` · [src/angerona/gui/telemetry_storage_controls.py:132](../../src/angerona/gui/telemetry_storage_controls.py#L132) |
| Block for this run | QPushButton | `TelemetryStorageControls.__init__` | [src/angerona/gui/telemetry_storage_controls.py:160](../../src/angerona/gui/telemetry_storage_controls.py#L160) |
| Allow within targets | QPushButton | `TelemetryStorageControls.__init__` | [src/angerona/gui/telemetry_storage_controls.py:161](../../src/angerona/gui/telemetry_storage_controls.py#L161) |
| Apply now / retry | QPushButton | `TelemetryStorageControls.__init__` | [src/angerona/gui/telemetry_storage_controls.py:162](../../src/angerona/gui/telemetry_storage_controls.py#L162) |
| Review oversized pending event… | QPushButton | `TelemetryStorageControls.__init__` | `self._review_unit` · [src/angerona/gui/telemetry_storage_controls.py:179](../../src/angerona/gui/telemetry_storage_controls.py#L179) |

## Threat intel page

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| 🔎  Analyze Fixes (AI) | QPushButton | `ThreatIntelDashboard.__init__` | `self._analyze_all` · [src/angerona/gui/threat_intel_page.py:298](../../src/angerona/gui/threat_intel_page.py#L298) |
| ⓘ  Why no bulk ignore? | QPushButton | `ThreatIntelDashboard.__init__` | `self._mass_flag_ignore` · [src/angerona/gui/threat_intel_page.py:307](../../src/angerona/gui/threat_intel_page.py#L307) |
| 🔍  Deep Analysis | QPushButton | `ThreatIntelDashboard.__init__` | `self._open_deep_analysis` · [src/angerona/gui/threat_intel_page.py:316](../../src/angerona/gui/threat_intel_page.py#L316) |
| 🌐  Consult AI | QPushButton | `ThreatIntelDashboard.__init__` | `self._open_consult_ai` · [src/angerona/gui/threat_intel_page.py:324](../../src/angerona/gui/threat_intel_page.py#L324) |
| ↺  Refresh | QPushButton | `ThreatIntelDashboard.__init__` | `self._load_and_render` · [src/angerona/gui/threat_intel_page.py:332](../../src/angerona/gui/threat_intel_page.py#L332) |
| 📋  Staged | QPushButton | `ThreatIntelDashboard.__init__` | `self._show_staged` · [src/angerona/gui/threat_intel_page.py:336](../../src/angerona/gui/threat_intel_page.py#L336) |
| Generated label or icon | QPushButton | `ThreatIntelDashboard._mini_btn` | `slot` · [src/angerona/gui/threat_intel_page.py:544](../../src/angerona/gui/threat_intel_page.py#L544) |
| Close | QPushButton | `ThreatIntelDashboard._show_history` | `dlg.close` · [src/angerona/gui/threat_intel_page.py:597](../../src/angerona/gui/threat_intel_page.py#L597) |
| 📋  Confirm & Stage proposal | QPushButton | `ThreatIntelDashboard._apply_fix` | `_run` · [src/angerona/gui/threat_intel_page.py:1082](../../src/angerona/gui/threat_intel_page.py#L1082) |
| Cancel | QPushButton | `ThreatIntelDashboard._apply_fix` | `dlg.reject` · [src/angerona/gui/threat_intel_page.py:1085](../../src/angerona/gui/threat_intel_page.py#L1085) |
| Generated label or icon | QPushButton | `ThreatIntelDashboard._stage_review` | `_toggle` · [src/angerona/gui/threat_intel_page.py:1210](../../src/angerona/gui/threat_intel_page.py#L1210) |
| 🕑 History | QPushButton | `ThreatIntelDashboard._stage_review` | `lambda: self._show_history(cve)` · [src/angerona/gui/threat_intel_page.py:1217](../../src/angerona/gui/threat_intel_page.py#L1217) |
| 🔎 Analyze fix | QPushButton | `ThreatIntelDashboard._stage_review` | `_do_analyze` · [src/angerona/gui/threat_intel_page.py:1230](../../src/angerona/gui/threat_intel_page.py#L1230) |
| 📋 Stage proposal | QPushButton | `ThreatIntelDashboard._stage_review` | `lambda: (self._apply_fix(cve, self._cached_analysis(cve, rec) or {}), dlg.accept())` · [src/angerona/gui/threat_intel_page.py:1231](../../src/angerona/gui/threat_intel_page.py#L1231) |
| ↩ Stage rollback | QPushButton | `ThreatIntelDashboard._stage_review` | `lambda: (self._revert_fix(cve), dlg.accept())` · [src/angerona/gui/threat_intel_page.py:1232](../../src/angerona/gui/threat_intel_page.py#L1232) |
| 🚫 Mark not applicable | QPushButton | `ThreatIntelDashboard._stage_review` | `_mark_not_applicable` · [src/angerona/gui/threat_intel_page.py:1233](../../src/angerona/gui/threat_intel_page.py#L1233) |
| NVD detail | QPushButton | `ThreatIntelDashboard._stage_review` | `lambda: _open(f'https://nvd.nist.gov/vuln/detail/{quote_plus(cve)}')` · [src/angerona/gui/threat_intel_page.py:1297](../../src/angerona/gui/threat_intel_page.py#L1297) |
| CISA KEV entry | QPushButton | `ThreatIntelDashboard._stage_review` | `lambda: _open('https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + quote_plus(cve))` · [src/angerona/gui/threat_intel_page.py:1299](../../src/angerona/gui/threat_intel_page.py#L1299) |
| Vendor advisory | QPushButton | `ThreatIntelDashboard._stage_review` | `lambda: _open('https://www.google.com/search?q=' + quote_plus(f'{cve} {vendor} {prod} security advisory patch'))` · [src/angerona/gui/threat_intel_page.py:1303](../../src/angerona/gui/threat_intel_page.py#L1303) |
| Confirm & Stage | QPushButton | `ThreatIntelDashboard._stage_review` | `_confirm` · [src/angerona/gui/threat_intel_page.py:1311](../../src/angerona/gui/threat_intel_page.py#L1311) |
| Close | QPushButton | `ThreatIntelDashboard._stage_review` | `dlg.close` · [src/angerona/gui/threat_intel_page.py:1312](../../src/angerona/gui/threat_intel_page.py#L1312) |
| Close | QPushButton | `ThreatIntelDashboard._show_staged` | `dlg.close` · [src/angerona/gui/threat_intel_page.py:1350](../../src/angerona/gui/threat_intel_page.py#L1350) |

## Top talkers

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Resolve hostnames: off | QPushButton | `TopTalkersDialog.__init__` | `lambda on: self._resolve_chk.setText(f"Resolve hostnames: {('on' if on else 'off')}")` · [src/angerona/gui/top_talkers.py:271](../../src/angerona/gui/top_talkers.py#L271) |
| Refresh now | QPushButton | `TopTalkersDialog.__init__` | `lambda: self.refresh(user_requested=True)` · [src/angerona/gui/top_talkers.py:277](../../src/angerona/gui/top_talkers.py#L277) |
| Close | QPushButton | `TopTalkersDialog.__init__` | `self.close` · [src/angerona/gui/top_talkers.py:279](../../src/angerona/gui/top_talkers.py#L279) |
| ✓ Mark reviewed | QPushButton | `TopTalkersDialog._process_actions` | `_allow` · [src/angerona/gui/top_talkers.py:411](../../src/angerona/gui/top_talkers.py#L411) |
| ⛔ Contain via Combat | QPushButton | `TopTalkersDialog._process_actions` | `_block` · [src/angerona/gui/top_talkers.py:412](../../src/angerona/gui/top_talkers.py#L412) |
| Close | QPushButton | `TopTalkersDialog._process_actions` | `dlg.close` · [src/angerona/gui/top_talkers.py:413](../../src/angerona/gui/top_talkers.py#L413) |
| 🤖 Ask AI | QPushButton | `TopTalkersDialog._process_actions` | `_ai` · [src/angerona/gui/top_talkers.py:413](../../src/angerona/gui/top_talkers.py#L413) |

## Tour

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Skip tour | QPushButton | `CoachMarks.__init__` | `self.close` · [src/angerona/gui/tour.py:129](../../src/angerona/gui/tour.py#L129) |
| Back | QPushButton | `CoachMarks.__init__` | `self._previous` · [src/angerona/gui/tour.py:130](../../src/angerona/gui/tour.py#L130) |
| Next → | QPushButton | `CoachMarks.__init__` | `self._advance` · [src/angerona/gui/tour.py:131](../../src/angerona/gui/tour.py#L131) |

## Ugcap page

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Open vault… | QPushButton | `UGCAPPage._build_vault_tab` | `self._choose_existing_vault` · [src/angerona/gui/ugcap_page.py:122](../../src/angerona/gui/ugcap_page.py#L122) |
| New vault path… | QPushButton | `UGCAPPage._build_vault_tab` | `self._choose_new_vault` · [src/angerona/gui/ugcap_page.py:125](../../src/angerona/gui/ugcap_page.py#L125) |
| Verify now | QPushButton | `UGCAPPage._build_vault_tab` | `self._verify` · [src/angerona/gui/ugcap_page.py:136](../../src/angerona/gui/ugcap_page.py#L136) |
| Initialize baseline | QPushButton | `UGCAPPage._build_vault_tab` | `self._initialize` · [src/angerona/gui/ugcap_page.py:139](../../src/angerona/gui/ugcap_page.py#L139) |
| Lock workspace | QPushButton | `UGCAPPage._build_vault_tab` | `self._lock` · [src/angerona/gui/ugcap_page.py:143](../../src/angerona/gui/ugcap_page.py#L143) |
| Restore selected reviewed paths | QPushButton | `UGCAPPage._build_vault_tab` | `self._restore` · [src/angerona/gui/ugcap_page.py:165](../../src/angerona/gui/ugcap_page.py#L165) |
| Vault / Review | Tab | `UGCAPPage._build_vault_tab` | [src/angerona/gui/ugcap_page.py:176](../../src/angerona/gui/ugcap_page.py#L176) |
| Enable UGCAP scheduled integrity challenges | QCheckBox | `UGCAPPage._build_settings_tab` | `self._mark_settings_dirty` · [src/angerona/gui/ugcap_page.py:181](../../src/angerona/gui/ugcap_page.py#L181) |
| Request local-host isolation when integrity divergence is detected | QCheckBox | `UGCAPPage._build_settings_tab` | `self._mark_settings_dirty` · [src/angerona/gui/ugcap_page.py:197](../../src/angerona/gui/ugcap_page.py#L197) |
| Apply UGCAP settings | QPushButton | `UGCAPPage._build_settings_tab` | `self._save_settings` · [src/angerona/gui/ugcap_page.py:204](../../src/angerona/gui/ugcap_page.py#L204) |
| Provision hardware TPM key | QPushButton | `UGCAPPage._build_settings_tab` | `self._provision_hardware` · [src/angerona/gui/ugcap_page.py:207](../../src/angerona/gui/ugcap_page.py#L207) |
| Schedule / Hardware | Tab | `UGCAPPage._build_settings_tab` | [src/angerona/gui/ugcap_page.py:221](../../src/angerona/gui/ugcap_page.py#L221) |
| Readiness / Results | Tab | `UGCAPPage._build_readiness_tab` | [src/angerona/gui/ugcap_page.py:232](../../src/angerona/gui/ugcap_page.py#L232) |
| How it works / Limits | Tab | `UGCAPPage._build_limits_tab` | [src/angerona/gui/ugcap_page.py:238](../../src/angerona/gui/ugcap_page.py#L238) |
| Require the separately enrolled UGCAP witness | QCheckBox | `UGCAPPage._build_witness_tab` | [src/angerona/gui/ugcap_page.py:249](../../src/angerona/gui/ugcap_page.py#L249) |
| Apply witness enrollment | QPushButton | `UGCAPPage._build_witness_tab` | `self._save_witness_settings` · [src/angerona/gui/ugcap_page.py:278](../../src/angerona/gui/ugcap_page.py#L278) |
| Provision / show host public key | QPushButton | `UGCAPPage._build_witness_tab` | `lambda: self._witness_command('queue_provision_witness_key')` · [src/angerona/gui/ugcap_page.py:281](../../src/angerona/gui/ugcap_page.py#L281) |
| Check witness now | QPushButton | `UGCAPPage._build_witness_tab` | `lambda: self._witness_command('queue_probe_witness')` · [src/angerona/gui/ugcap_page.py:284](../../src/angerona/gui/ugcap_page.py#L284) |
| Independent Witness | Tab | `UGCAPPage._build_witness_tab` | [src/angerona/gui/ugcap_page.py:307](../../src/angerona/gui/ugcap_page.py#L307) |

## Update controller

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Review current storage | QPushButton | `SourceUpdateStorageDialog.__init__` | `controller.review_storage` · [src/angerona/gui/update_controller.py:357](../../src/angerona/gui/update_controller.py#L357) |
| Export selected backup | QPushButton | `SourceUpdateStorageDialog.__init__` | `self._export_selected` · [src/angerona/gui/update_controller.py:358](../../src/angerona/gui/update_controller.py#L358) |
| Permanently delete selected backup | QPushButton | `SourceUpdateStorageDialog.__init__` | `self._delete_selected` · [src/angerona/gui/update_controller.py:359](../../src/angerona/gui/update_controller.py#L359) |
| Recheck prepared update | QPushButton | `SourceUpdateStorageDialog.__init__` | `controller.recheck_prepared_activation` · [src/angerona/gui/update_controller.py:366](../../src/angerona/gui/update_controller.py#L366) |
| Change retention limits | QPushButton | `SourceUpdateStorageDialog.__init__` | `self._save_policy` · [src/angerona/gui/update_controller.py:380](../../src/angerona/gui/update_controller.py#L380) |

## Upgrade console

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Open Settings > Mobile Integration | QPushButton | `AngeronaUpgradeConsole._init_mobile_tab` | `lambda: self._open_settings_tab('Mobile Integration')` · [src/angerona/gui/upgrade_console.py:250](../../src/angerona/gui/upgrade_console.py#L250) |
| Send confirmed test notification | QPushButton | `AngeronaUpgradeConsole._init_mobile_tab` | `self._test_mobile` · [src/angerona/gui/upgrade_console.py:254](../../src/angerona/gui/upgrade_console.py#L254) |
| Mobile Integration | Tab | `AngeronaUpgradeConsole._init_mobile_tab` | [src/angerona/gui/upgrade_console.py:261](../../src/angerona/gui/upgrade_console.py#L261) |
| Open Settings ▸ API Keys | QPushButton | `AngeronaUpgradeConsole._init_ai_sandbox_tab` | `self._open_api_key_settings` · [src/angerona/gui/upgrade_console.py:338](../../src/angerona/gui/upgrade_console.py#L338) |
| Install | QPushButton | `AngeronaUpgradeConsole._init_ai_sandbox_tab` | [src/angerona/gui/upgrade_console.py:371](../../src/angerona/gui/upgrade_console.py#L371) |
| Activate | QPushButton | `AngeronaUpgradeConsole._init_ai_sandbox_tab` | [src/angerona/gui/upgrade_console.py:372](../../src/angerona/gui/upgrade_console.py#L372) |
| Roll Back | QPushButton | `AngeronaUpgradeConsole._init_ai_sandbox_tab` | [src/angerona/gui/upgrade_console.py:373](../../src/angerona/gui/upgrade_console.py#L373) |
| Remove | QPushButton | `AngeronaUpgradeConsole._init_ai_sandbox_tab` | [src/angerona/gui/upgrade_console.py:374](../../src/angerona/gui/upgrade_console.py#L374) |
| Implement Code into a Sandbox File… | QPushButton | `AngeronaUpgradeConsole._init_ai_sandbox_tab` | `self._implement_code` · [src/angerona/gui/upgrade_console.py:394](../../src/angerona/gui/upgrade_console.py#L394) |
| AI Sandbox & Models | Tab | `AngeronaUpgradeConsole._init_ai_sandbox_tab` | [src/angerona/gui/upgrade_console.py:400](../../src/angerona/gui/upgrade_console.py#L400) |
| Watchdog Hub | Tab | `AngeronaUpgradeConsole._init_watchdog_tab` | [src/angerona/gui/upgrade_console.py:753](../../src/angerona/gui/upgrade_console.py#L753) |
| Telemetry Hub | Tab | `AngeronaUpgradeConsole._init_telemetry_tab` | [src/angerona/gui/upgrade_console.py:880](../../src/angerona/gui/upgrade_console.py#L880) |

## Usb approval dialog

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Keep blocked | QPushButton | `UsbApprovalDialog.__init__` | `self._deny` · [src/angerona/gui/usb_approval_dialog.py:132](../../src/angerona/gui/usb_approval_dialog.py#L132) |
| Generated label or icon | QPushButton | `UsbApprovalDialog.__init__` | `self._approve` · [src/angerona/gui/usb_approval_dialog.py:135](../../src/angerona/gui/usb_approval_dialog.py#L135) |

## Watchdog settings

| Control | Kind | Owning function | Handler or source |
| --- | --- | --- | --- |
| Enable unsigned third watchdog · reduced protection (restart required) | QCheckBox | `WatchdogSettingsPanel.__init__` | [src/angerona/gui/watchdog_settings.py:51](../../src/angerona/gui/watchdog_settings.py#L51) |
| Refresh current status | QPushButton | `WatchdogSettingsPanel.__init__` | `self.refresh_status` · [src/angerona/gui/watchdog_settings.py:88](../../src/angerona/gui/watchdog_settings.py#L88) |
| Select signed file… | QPushButton | `WatchdogSettingsPanel.__init__` | `self._select_candidate` · [src/angerona/gui/watchdog_settings.py:109](../../src/angerona/gui/watchdog_settings.py#L109) |
| Verify selected signature | QPushButton | `WatchdogSettingsPanel.__init__` | `self._inspect_selected` · [src/angerona/gui/watchdog_settings.py:115](../../src/angerona/gui/watchdog_settings.py#L115) |
| Prepare signing update | QPushButton | `WatchdogSettingsPanel.__init__` | `self._prepare_update` · [src/angerona/gui/watchdog_settings.py:119](../../src/angerona/gui/watchdog_settings.py#L119) |
| Export update request… | QPushButton | `WatchdogSettingsPanel.__init__` | `self._export_update` · [src/angerona/gui/watchdog_settings.py:138](../../src/angerona/gui/watchdog_settings.py#L138) |
| Open signing guide | QPushButton | `WatchdogSettingsPanel.__init__` | `self._open_guide` · [src/angerona/gui/watchdog_settings.py:147](../../src/angerona/gui/watchdog_settings.py#L147) |
