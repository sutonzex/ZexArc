//! 应用状态与 eframe 入口。

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Instant;

use zex_app::edit_job::{validate_rename, EditOperation, EditRequest};
use zex_app::{
    is_executable_entry, is_supported_archive, load_settings, resolve_double_click, save_settings,
    settings_path, ArchiveListing, CompressionLevel, ConflictSetting, DoubleClickAction,
    EncodingSetting, LanguageSetting, Settings, ShellCommand, ViewMode,
};
use zex_core::extract::ConflictPolicy;
use zex_core::progress::CancelToken;

use crate::drag_out::{start_system_drag, system_drag_allowed, DragRequest};
use crate::fonts::install_cjk_fonts;
use crate::i18n::{t, Key};
use crate::jobs::{
    is_password_error, spawn_worker, Command, EntryOpenMode, EntryOpenRequest, Event, OpenRequest,
};
use crate::theme::{apply_theme, palette};
use crate::ui::breadcrumbs::show_breadcrumbs;
use crate::ui::compress_dialog::{
    error_text, format_extension, format_for_archive, show_compress_dialog, CompressOutcome,
    CompressState,
};
use crate::ui::context_menu::show_context_menu;
use crate::ui::dialogs::{
    show_ask_prompt, show_ask_startup, show_delete_confirm, show_entry_password,
    show_open_executable, show_open_password, show_password_prompt, show_rename_prompt, AskAction,
    AskChoice, AskPrompt, DeleteAction, EntryPasswordAction, EntryPasswordPrompt,
    OpenExecutableAction, OpenExecutablePrompt, OpenPasswordAction, OpenPasswordPrompt,
    PasswordAction, PasswordPrompt, RenameAction, RenamePrompt,
};
use crate::ui::file_table::{parent_dir, show_file_table, TableActivation};
use crate::ui::format_bytes;
use crate::ui::header::{show_header, HeaderAction, HeaderState, HEADER_HEIGHT};
use crate::ui::progress::{
    append_error_log, should_confirm_close, show_create_progress, show_progress,
    CreateProgressAction, CreateUiState, ExtractUiState, ProgressAction,
};
use crate::ui::settings::{show_settings, SettingsAction};
use crate::ui::status_bar::{show_status_bar, EncodingStatus};
use crate::ui::tree::{build_tree, show_tree};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    Archive,
    Settings,
}

/// 「先询问」确认所需的上下文。
struct AskState {
    path: PathBuf,
    here_dest: PathBuf,
    folder_dest: PathBuf,
    conflict: ConflictSetting,
    encoding: EncodingSetting,
    open_folder_after: bool,
    choice: Option<AskChoice>,
    remember: bool,
    centered: bool,
}

/// 右键菜单状态：条目路径与屏幕坐标。
#[derive(Clone)]
struct ContextMenuState {
    path: String,
    position: egui::Pos2,
}

/// 原地编辑的进度状态。
#[derive(Default)]
struct EditUiState {
    done: bool,
    entries: usize,
    current: String,
    processed: u64,
    total: u64,
}

impl EditUiState {
    fn fraction(&self) -> f32 {
        if self.done {
            return 1.0;
        }
        if self.total > 0 {
            (self.processed as f32 / self.total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
}

/// 单实例监听线程收到消息后用它唤醒 UI。`ZexApp::new` 创建时绑定。
static FORWARD_CTX: std::sync::OnceLock<egui::Context> = std::sync::OnceLock::new();

/// 唤醒 UI 线程，让 `forward_rx` 里的命令在窗口空闲时也能被处理。
pub fn wake_forward_ui() {
    if let Some(ctx) = FORWARD_CTX.get() {
        ctx.request_repaint();
    }
}

pub struct ZexApp {
    settings: Settings,
    listing: Option<ArchiveListing>,
    view: View,
    view_mode: ViewMode,
    current_dir: String,
    expanded: HashSet<String>,
    selected: Option<String>,
    command_tx: Sender<Command>,
    event_rx: Receiver<Event>,
    forward_rx: Receiver<String>,
    error: Option<String>,
    extract: ExtractUiState,
    cancel: Option<CancelToken>,
    password: Option<PasswordPrompt>,
    ask: Option<AskState>,
    open_request: Option<OpenRequest>,
    open_password: Option<OpenPasswordPrompt>,
    entry_open: Option<OpenExecutablePrompt>,
    entry_password: Option<EntryPasswordPrompt>,
    context_menu: Option<ContextMenuState>,
    rename_prompt: Option<RenamePrompt>,
    delete_confirm: Option<String>,
    edit: Option<EditUiState>,
    /// 正在从文件表拖动的条目（归档内路径）。
    dragging_entry: Option<String>,
    /// 应用内投放后排队的逐条解压请求。
    drop_queue: VecDeque<zex_app::ExtractRequest>,
    extract_open_folder: bool,
    encoding_hint: Option<String>,
    compress: Option<CompressState>,
    create: CreateUiState,
    shell_queue: VecDeque<ShellCommand>,
    shell_auto_close: bool,
    pending_append: Option<Vec<PathBuf>>,
    pending_shell_disable: bool,
    shell_had_failure: bool,
    shell_keep_open: bool,
    close_after_shell: bool,
    last_extract_request: Option<zex_app::ExtractRequest>,
    last_extract_dest: Option<PathBuf>,
    close_confirm: bool,
    allow_close: bool,
    startup_ask: bool,
    task_mode: bool,
    dark: bool,
}

impl ZexApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        forward_rx: Receiver<String>,
        initial: Option<ShellCommand>,
        startup_ask: bool,
        task_mode: bool,
        task_auto_close: bool,
    ) -> Self {
        install_cjk_fonts(&cc.egui_ctx);
        let _ = FORWARD_CTX.set(cc.egui_ctx.clone());
        let settings = load_settings(&settings_path());
        apply_theme(&cc.egui_ctx, settings.theme);
        if settings.shell_context_menu {
            if let Some(paths) = current_shell_paths(true) {
                let _ = zex_app::register_context_menu(&paths);
            }
        }
        if settings.file_associations {
            if let Some(paths) = current_shell_paths(false) {
                let _ = zex_app::register_file_associations(&paths);
            }
        }
        let dark = cc.egui_ctx.theme() == egui::Theme::Dark;

        let (command_tx, command_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        spawn_worker(command_rx, event_tx, cc.egui_ctx.clone());

        let shell_auto_close = task_auto_close
            || matches!(
                initial.as_ref(),
                Some(ShellCommand::ExtractHere(_) | ShellCommand::ExtractTo(_))
            );
        let startup_ask =
            startup_ask && matches!(initial.as_ref(), Some(ShellCommand::Activate(_)));
        let ask = if startup_ask {
            match initial.as_ref() {
                Some(ShellCommand::Activate(path)) => Some(ask_state_for(path, &settings)),
                _ => None,
            }
        } else {
            None
        };
        let shell_queue = if startup_ask {
            VecDeque::new()
        } else {
            initial.into_iter().collect()
        };

        Self {
            view_mode: settings.default_view_mode,
            settings,
            listing: None,
            view: View::Archive,
            current_dir: String::new(),
            expanded: HashSet::new(),
            selected: None,
            command_tx,
            event_rx,
            forward_rx,
            error: None,
            extract: ExtractUiState::default(),
            cancel: None,
            password: None,
            ask,
            open_request: None,
            open_password: None,
            entry_open: None,
            entry_password: None,
            context_menu: None,
            rename_prompt: None,
            delete_confirm: None,
            edit: None,
            dragging_entry: None,
            drop_queue: VecDeque::new(),
            extract_open_folder: false,
            encoding_hint: None,
            compress: None,
            create: CreateUiState::default(),
            shell_queue,
            shell_auto_close,
            pending_append: None,
            pending_shell_disable: false,
            shell_had_failure: false,
            shell_keep_open: false,
            close_after_shell: false,
            last_extract_request: None,
            last_extract_dest: None,
            close_confirm: false,
            allow_close: false,
            startup_ask,
            task_mode,
            dark,
        }
    }

    fn brand(&self) -> &'static str {
        match self.settings.language {
            LanguageSetting::ZhCn => "方寸",
            LanguageSetting::En => "ZexArch",
        }
    }

    fn archive_name(&self) -> Option<String> {
        self.listing
            .as_ref()
            .and_then(|listing| listing.path.file_name())
            .and_then(|name| name.to_str())
            .map(str::to_owned)
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                Event::Opened(listing) => {
                    if self.extract.running && self.extract.total.is_none() {
                        let total = listing
                            .entries
                            .iter()
                            .filter(|entry| !entry.is_dir)
                            .filter_map(|entry| entry.size)
                            .sum::<u64>();
                        if total > 0 {
                            self.extract.total = Some(total);
                        }
                    }
                    self.expanded = first_level_dirs(&listing);
                    self.current_dir.clear();
                    self.selected = None;
                    self.error = None;
                    self.listing = Some(listing);
                    self.encoding_hint = self
                        .open_request
                        .take()
                        .and_then(|request| request.encoding);
                    if let Some(paths) = self.pending_append.take() {
                        self.open_append_dialog(paths);
                    } else {
                        self.start_next_shell();
                    }
                }
                Event::OpenFailed { kind, request } => {
                    if !is_password_error(&kind) {
                        self.pending_append = None;
                    }
                    if is_password_error(&kind) {
                        let message = if kind == "WrongPassword" {
                            "密码错误，请重试。"
                        } else {
                            "该归档需要密码。"
                        };
                        if self.open_password.is_none() {
                            self.open_password = Some(OpenPasswordPrompt {
                                request,
                                input: String::new(),
                                error: message.to_owned(),
                            });
                        } else if let Some(prompt) = self.open_password.as_mut() {
                            prompt.request = request;
                            prompt.error = message.to_owned();
                        }
                    } else {
                        self.error = Some(format!("打开失败：{kind}"));
                    }
                }
                Event::EntryOpened => {
                    self.entry_open = None;
                    self.entry_password = None;
                }
                Event::EntryOpenFailed { kind, request } => {
                    if is_password_error(&kind) {
                        let message = if kind == "WrongPassword" {
                            "密码错误，请重试。"
                        } else {
                            "该归档需要密码。"
                        };
                        if self.entry_password.is_none() {
                            self.entry_password = Some(EntryPasswordPrompt {
                                request,
                                input: String::new(),
                                error: message.to_owned(),
                            });
                        } else if let Some(prompt) = self.entry_password.as_mut() {
                            prompt.request = request;
                            prompt.error = message.to_owned();
                        }
                        if let Some(prompt) = self.entry_open.as_mut() {
                            prompt.busy = false;
                        }
                    } else if self.entry_open.is_some() {
                        if let Some(prompt) = self.entry_open.as_mut() {
                            prompt.error = Some(format!("打开失败：{kind}"));
                            prompt.busy = false;
                        }
                    } else {
                        self.error = Some(format!("打开失败：{kind}"));
                    }
                }
                Event::EntryOpenCancelled => {
                    self.entry_open = None;
                }
                Event::ExtractProgress(progress) => {
                    self.extract.apply_progress(progress);
                }
                Event::ExtractDone(event) => {
                    let dest = event.dest.clone();
                    self.extract.apply_done(&event.report);
                    self.cancel = None;
                    self.last_extract_dest = Some(dest.clone());
                    if event.open_folder_after {
                        let _ = self.command_tx.send(Command::OpenShell(dest));
                    }
                    let shell_pending = !self.shell_queue.is_empty();
                    let drop_pending = !self.drop_queue.is_empty();
                    // 队列还有任务或有失败时先不启动倒计时；全部成功且队列为空才自动关闭。
                    if shell_pending
                        || drop_pending
                        || self.shell_keep_open
                        || self.shell_had_failure
                    {
                        self.extract.countdown = None;
                    } else {
                        self.extract.countdown = Some(3.0);
                    }
                    if drop_pending {
                        self.start_next_drop_extract();
                    } else if shell_pending {
                        self.start_next_shell();
                    }
                }
                Event::ExtractFailed { kind, request } => {
                    let password_error = is_password_error(&kind);
                    let archive = request.archive.clone();
                    let dest = request.dest.clone();
                    self.extract.apply_error(kind.clone());
                    self.cancel = None;
                    self.drop_queue.clear();
                    if password_error {
                        self.shell_keep_open = true;
                        self.password = Some(PasswordPrompt {
                            request,
                            input: String::new(),
                            error: if kind == "WrongPassword" {
                                "密码错误，请重试。".to_owned()
                            } else {
                                "该归档需要密码。".to_owned()
                            },
                        });
                    } else {
                        // 只记录错误类型与路径摘要，绝不写入密码。
                        let message = format!(
                            "extract failed: kind={kind} archive={} dest={}",
                            archive.display(),
                            dest.display()
                        );
                        let _ = append_error_log(&error_log_path(), &message);
                        self.last_extract_request = Some(request);
                        self.last_extract_dest = Some(dest);
                        self.shell_keep_open = true;
                        self.shell_had_failure = true;
                        // 应用内拖出的批量任务失败后停止，避免继续写同一目标目录。
                        self.drop_queue.clear();
                        // 保留浮窗，等待用户重试或查看日志；不自动推进队列。
                    }
                }
                Event::ExtractCancelled => {
                    self.extract = ExtractUiState::default();
                    self.cancel = None;
                    self.last_extract_request = None;
                    self.last_extract_dest = None;
                    self.shell_queue.clear();
                    self.drop_queue.clear();
                }
                Event::CreateProgress(progress) => {
                    self.create.apply_progress(progress);
                }
                Event::CreateDone(report) => {
                    let append = self.create.append;
                    self.create.apply_done(&report);
                    self.cancel = None;
                    if append {
                        // 重建后的归档统一写 UTF-8，清除旧编码覆盖后再重列。
                        self.encoding_hint = None;
                        if let Some(listing) = &self.listing {
                            let path = listing.path.clone();
                            let _ = self.command_tx.send(Command::Relist { path });
                        }
                    }
                }
                Event::CreateFailed(error) => {
                    let message = error_text(self.settings.language, &error);
                    self.create.apply_error(message);
                    self.cancel = None;
                    self.shell_queue.clear();
                }
                Event::CreateCancelled => {
                    self.create = CreateUiState::default();
                    self.cancel = None;
                    self.shell_queue.clear();
                }
                Event::EditProgress(progress) => {
                    if let Some(edit) = self.edit.as_mut() {
                        edit.current = progress.current;
                        edit.processed = progress.processed;
                        edit.total = progress.total;
                    }
                }
                Event::EditDone(report) => {
                    self.edit = Some(EditUiState {
                        done: true,
                        entries: report.entries,
                        processed: report.bytes,
                        total: report.bytes,
                        ..EditUiState::default()
                    });
                    self.cancel = None;
                    self.selected = None;
                    self.error = None;
                    // 重建后的归档统一写 UTF-8，重新打开时不能沿用旧编码。
                    self.encoding_hint = None;
                    let request = OpenRequest {
                        path: report.output,
                        password: None,
                        encoding: None,
                    };
                    self.open_request = Some(request.clone());
                    let _ = self.command_tx.send(Command::OpenPath(request));
                }
                Event::EditFailed(error) => {
                    self.edit = None;
                    self.cancel = None;
                    if error != zex_app::CreateError::Cancelled {
                        let message = edit_error_text(self.settings.language, &error);
                        self.error = Some(format!(
                            "{}{message}",
                            t(self.settings.language, Key::EditFailed)
                        ));
                    }
                }
                Event::Refreshed(listing) => {
                    let keep_dir = !self.current_dir.is_empty()
                        && listing
                            .entries
                            .iter()
                            .any(|entry| entry.is_dir && entry.path.as_str() == self.current_dir);
                    self.listing = Some(listing);
                    if !keep_dir {
                        self.current_dir.clear();
                    }
                    self.selected = None;
                    self.error = None;
                }
                Event::RelistFailed(detail) => {
                    self.error = Some(format!(
                        "{}{detail}",
                        t(self.settings.language, Key::RefreshFailed)
                    ));
                }
            }
        }
    }

    /// 按设置执行一次双击动作。
    fn handle_double_click_path(&mut self, path: String) {
        if self.cancel.is_some() {
            self.error = Some(t(self.settings.language, Key::CompressBusy).to_owned());
            return;
        }
        let decision = resolve_double_click(&self.settings.double_click, Path::new(&path), None);
        match decision.action {
            DoubleClickAction::Open => {
                let request = OpenRequest {
                    path: PathBuf::from(path),
                    password: None,
                    encoding: encoding_slug(self.settings.default_encoding).map(str::to_owned),
                };
                self.open_request = Some(request.clone());
                let _ = self.command_tx.send(Command::OpenPath(request));
            }
            DoubleClickAction::ExtractHere | DoubleClickAction::ExtractToFolder => {
                if let Some(dest) = decision.dest {
                    self.start_extract_with(
                        PathBuf::from(path),
                        dest,
                        decision.conflict,
                        decision.encoding,
                        decision.open_folder_after,
                    );
                }
            }
            DoubleClickAction::Ask => {
                self.ask = Some(ask_state_for(Path::new(&path), &self.settings));
            }
            DoubleClickAction::None => {}
        }
    }

    fn start_extract_dialog(&mut self, entries: Option<Vec<String>>) {
        if self.cancel.is_some() {
            self.error = Some(t(self.settings.language, Key::CompressBusy).to_owned());
            return;
        }
        let Some(listing) = &self.listing else {
            return;
        };
        self.shell_keep_open = false;
        self.shell_had_failure = false;
        let cancel = CancelToken::new();
        self.cancel = Some(cancel.clone());
        let total = match &entries {
            Some(selection) => {
                let bytes = selection
                    .iter()
                    .map(|selected| {
                        entry_total_bytes(&listing.entries, selected.trim_end_matches('/'))
                    })
                    .fold(0u64, u64::saturating_add);
                (bytes > 0).then_some(bytes)
            }
            None => Some(
                listing
                    .entries
                    .iter()
                    .filter(|entry| !entry.is_dir)
                    .filter_map(|entry| entry.size)
                    .sum(),
            ),
        };
        self.extract = ExtractUiState {
            running: true,
            total,
            started_at: Some(Instant::now()),
            ..ExtractUiState::default()
        };
        self.last_extract_request = None;
        self.last_extract_dest = None;
        self.extract_open_folder = self.settings.open_folder_after_extract;
        let encoding = self
            .encoding_hint
            .clone()
            .or_else(|| encoding_slug(self.settings.default_encoding).map(str::to_owned));
        let _ = self.command_tx.send(Command::ExtractDialog {
            archive: listing.path.clone(),
            entries,
            password: None,
            conflict: conflict_policy(self.settings.conflict),
            encoding,
            open_folder_after: self.settings.open_folder_after_extract,
            cancel,
        });
    }

    fn start_extract_with(
        &mut self,
        archive: PathBuf,
        dest: PathBuf,
        conflict: ConflictSetting,
        encoding: EncodingSetting,
        open_folder_after: bool,
    ) {
        if self.cancel.is_some() {
            self.error = Some(t(self.settings.language, Key::CompressBusy).to_owned());
            return;
        }
        self.shell_keep_open = false;
        self.shell_had_failure = false;
        // 先把归档加载进主窗口，再开始解压；worker 按顺序处理这两条命令。
        let open = OpenRequest {
            path: archive.clone(),
            password: None,
            encoding: encoding_slug(encoding).map(str::to_owned),
        };
        self.open_request = Some(open.clone());
        let _ = self.command_tx.send(Command::OpenPath(open));
        let request = zex_app::ExtractRequest {
            archive,
            dest,
            conflict: conflict_policy(conflict),
            entries: None,
            password: None,
            encoding: encoding_slug(encoding).map(str::to_owned),
        };
        self.send_extract(request, open_folder_after);
    }

    fn send_extract(&mut self, request: zex_app::ExtractRequest, open_folder_after: bool) {
        if self.cancel.is_some() {
            self.error = Some(t(self.settings.language, Key::CompressBusy).to_owned());
            return;
        }
        let cancel = CancelToken::new();
        self.cancel = Some(cancel.clone());
        self.extract = ExtractUiState {
            running: true,
            started_at: Some(Instant::now()),
            ..ExtractUiState::default()
        };
        self.extract_open_folder = open_folder_after;
        self.last_extract_request = Some(request.clone());
        self.last_extract_dest = Some(request.dest.clone());
        let _ = self.command_tx.send(Command::Extract {
            request,
            open_folder_after,
            cancel,
        });
    }

    /// 应用内投放：把每个条目排成独立的单条目解压请求，解压到归档所在目录。
    fn start_drop_extract(&mut self, entries: Vec<String>) {
        self.shell_keep_open = false;
        self.shell_had_failure = false;
        let Some(listing) = self.listing.as_ref() else {
            return;
        };
        let archive = listing.path.clone();
        let dest = drop_target_dir(&archive);
        let encoding = self.encoding_hint.clone();
        for entry in entries {
            let selection = entry_selection(&listing.entries, &entry);
            self.drop_queue.push_back(zex_app::ExtractRequest {
                archive: archive.clone(),
                dest: dest.clone(),
                conflict: ConflictPolicy::Rename,
                entries: Some(vec![selection]),
                password: None,
                encoding: encoding.clone(),
            });
        }
        self.start_next_drop_extract();
    }

    fn start_next_drop_extract(&mut self) {
        if self.cancel.is_some() || self.password.is_some() || self.drop_queue.is_empty() {
            return;
        }
        let Some(request) = self.drop_queue.pop_front() else {
            return;
        };
        self.send_extract(request, false);
    }

    /// 条目拖到窗口外时启动 Windows 系统拖放；DoDragDrop 会阻塞 UI 线程。
    fn maybe_start_system_drag(&mut self, ctx: &egui::Context) {
        let Some(entry) = self.dragging_entry.clone() else {
            return;
        };
        if !egui::DragAndDrop::has_payload_of_type::<String>(ctx) {
            self.dragging_entry = None;
            return;
        }
        let (down, pointer) =
            ctx.input(|input| (input.pointer.primary_down(), input.pointer.hover_pos()));
        if !down {
            self.dragging_entry = None;
            return;
        }
        let outside = pointer.is_none_or(|position| !ctx.viewport_rect().contains(position));
        if !outside {
            return;
        }
        self.begin_system_drag(&entry, ctx);
    }

    fn begin_system_drag(&mut self, entry: &str, ctx: &egui::Context) {
        self.dragging_entry = None;
        let Some(listing) = self.listing.as_ref() else {
            return;
        };
        let total_bytes = entry_total_bytes(&listing.entries, entry);
        if !system_drag_allowed(total_bytes) {
            self.error = Some(t(self.settings.language, Key::DragTooLarge).to_owned());
            return;
        }
        let request = DragRequest {
            archive: listing.path.clone(),
            entries: vec![entry_selection(&listing.entries, entry)],
            encoding: self.encoding_hint.clone(),
            total_bytes,
        };
        let result = start_system_drag(request);
        egui::DragAndDrop::clear_payload(ctx);
        ctx.stop_dragging();
        ctx.request_repaint();
        if let Err(message) = result {
            self.error = Some(format!(
                "{}{message}",
                t(self.settings.language, Key::DragExtractFailed)
            ));
        }
    }

    fn start_shell_extract(&mut self, paths: Vec<PathBuf>, to_folder: bool) {
        let single = paths.len() == 1;
        let mut iter = paths.into_iter();
        let Some(first) = iter.next() else {
            return;
        };
        for path in iter.rev() {
            self.shell_queue.push_front(if to_folder {
                ShellCommand::ExtractTo(vec![path])
            } else {
                ShellCommand::ExtractHere(vec![path])
            });
        }
        let parent = first.parent().unwrap_or_else(|| Path::new("."));
        let dest = if to_folder {
            parent.join(archive_stem(&first))
        } else {
            parent.to_path_buf()
        };
        let encoding = encoding_slug(self.settings.default_encoding).map(str::to_owned);
        if self.task_mode {
            // 先列出归档，任务窗才能算出进度总量和剩余时间。
            let open = OpenRequest {
                path: first.clone(),
                password: None,
                encoding: encoding.clone(),
            };
            self.open_request = Some(open.clone());
            let _ = self.command_tx.send(Command::OpenPath(open));
        }
        let request = zex_app::ExtractRequest {
            archive: first,
            dest,
            conflict: ConflictPolicy::Rename,
            entries: None,
            password: None,
            encoding,
        };
        let open_after = single && self.settings.open_folder_after_extract;
        self.send_extract(request, open_after);
    }

    fn open_append_shell(&mut self, paths: Vec<PathBuf>) {
        let Some(target) = rfd::FileDialog::new()
            .add_filter(
                "Archives",
                &["zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst", "tgz"],
            )
            .pick_file()
        else {
            self.shell_queue.clear();
            if self.task_mode {
                self.close_after_shell = true;
            }
            return;
        };
        self.pending_append = Some(paths);
        let request = OpenRequest {
            path: target,
            password: None,
            encoding: None,
        };
        self.open_request = Some(request.clone());
        let _ = self.command_tx.send(Command::OpenPath(request));
    }

    fn start_next_shell(&mut self) {
        if self.cancel.is_some()
            || self.compress.is_some()
            || self.close_after_shell
            || !self.drop_queue.is_empty()
            || self.shell_queue.is_empty()
        {
            return;
        }
        let Some(command) = self.shell_queue.pop_front() else {
            return;
        };
        if matches!(
            &command,
            ShellCommand::Activate(_)
                | ShellCommand::Open(_)
                | ShellCommand::ExtractHere(_)
                | ShellCommand::ExtractTo(_)
        ) {
            self.view = View::Archive;
        }
        match command {
            ShellCommand::Activate(path) => {
                self.handle_double_click_path(path.display().to_string());
            }
            ShellCommand::Open(path) => {
                let request = OpenRequest {
                    path,
                    password: None,
                    encoding: None,
                };
                self.open_request = Some(request.clone());
                let _ = self.command_tx.send(Command::OpenPath(request));
            }
            ShellCommand::ExtractHere(paths) => self.start_shell_extract(paths, false),
            ShellCommand::ExtractTo(paths) => self.start_shell_extract(paths, true),
            ShellCommand::Compress(paths) => self.open_new_dialog(paths),
            ShellCommand::Append(paths) => self.open_append_shell(paths),
        }
    }

    fn open_new_dialog(&mut self, sources: Vec<PathBuf>) {
        if self.cancel.is_some() {
            self.error = Some(t(self.settings.language, Key::CompressBusy).to_owned());
            return;
        }
        self.compress = Some(CompressState::new(self.settings.language, sources));
    }

    fn open_append_dialog(&mut self, sources: Vec<PathBuf>) {
        if self.cancel.is_some() {
            self.error = Some(t(self.settings.language, Key::CompressBusy).to_owned());
            return;
        }
        let Some(listing) = &self.listing else {
            return;
        };
        let Some(format) = format_for_archive(&listing.path) else {
            self.error = Some(t(self.settings.language, Key::AppendUnsupported).to_owned());
            return;
        };
        self.compress = Some(CompressState::append(
            self.settings.language,
            listing.path.clone(),
            format,
            self.encoding_hint.clone(),
            sources,
        ));
    }

    fn sync_shell_integration(&mut self, before: &Settings) {
        if self.settings.shell_context_menu != before.shell_context_menu {
            let result = if self.settings.shell_context_menu {
                match current_shell_paths(true) {
                    Some(paths) => zex_app::register_context_menu(&paths),
                    None => Err("zex-shell-win-*.dll not found".to_owned()),
                }
            } else {
                zex_app::unregister_context_menu()
            };
            if let Err(error) = result {
                self.settings.shell_context_menu = before.shell_context_menu;
                self.error = Some(format!(
                    "{}{error}",
                    t(self.settings.language, Key::ShellRegisterFailed)
                ));
            }
        }
        if self.settings.file_associations != before.file_associations {
            if !self.settings.file_associations {
                let is_default = zex_app::ARCHIVE_EXTENSIONS
                    .iter()
                    .any(|extension| zex_app::is_progid_default(extension));
                if is_default {
                    self.settings.file_associations = true;
                    self.pending_shell_disable = true;
                    return;
                }
            }
            let result = if self.settings.file_associations {
                match current_shell_paths(false) {
                    Some(paths) => zex_app::register_file_associations(&paths),
                    None => Err("ZexArch.exe path unavailable".to_owned()),
                }
            } else {
                zex_app::unregister_file_associations()
            };
            if let Err(error) = result {
                self.settings.file_associations = before.file_associations;
                self.error = Some(format!(
                    "{}{error}",
                    t(self.settings.language, Key::ShellRegisterFailed)
                ));
            }
        }
    }

    fn repair_shell(&mut self) {
        let mut errors = Vec::new();
        if self.settings.shell_context_menu {
            match current_shell_paths(true) {
                Some(paths) => {
                    if let Err(error) = zex_app::register_context_menu(&paths) {
                        errors.push(error);
                    }
                }
                None => errors.push("zex-shell-win-*.dll not found".to_owned()),
            }
        }
        if self.settings.file_associations {
            match current_shell_paths(false) {
                Some(paths) => {
                    if let Err(error) = zex_app::register_file_associations(&paths) {
                        errors.push(error);
                    }
                }
                None => errors.push("ZexArch.exe path unavailable".to_owned()),
            }
        }
        if errors.is_empty() {
            self.error = None;
        } else {
            self.error = Some(format!(
                "{}{}",
                t(self.settings.language, Key::ShellRegisterFailed),
                errors.join("; ")
            ));
        }
    }

    fn disable_all_integration(&mut self) {
        let _ = zex_app::unregister_context_menu();
        let _ = zex_app::unregister_file_associations();
        self.settings.shell_context_menu = false;
        self.settings.file_associations = false;
        let _ = save_settings(&settings_path(), &self.settings);
        let _ = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Get-AppxPackage -Name ZexArch.Shell | Remove-AppxPackage",
            ])
            .status();
    }

    fn entry_request(&self, path: String, mode: EntryOpenMode) -> Option<EntryOpenRequest> {
        let listing = self.listing.as_ref()?;
        Some(EntryOpenRequest {
            archive: listing.path.clone(),
            entry: path,
            mode,
            password: None,
            encoding: self.encoding_hint.clone(),
        })
    }

    fn dispatch_entry(&mut self, path: String, mode: EntryOpenMode) {
        let Some(request) = self.entry_request(path, mode) else {
            return;
        };
        let _ = self.command_tx.send(Command::OpenEntry(request));
    }

    fn dispatch_entry_request(&mut self, request: EntryOpenRequest) {
        let _ = self.command_tx.send(Command::OpenEntry(request));
    }

    /// 检查当前归档能否原地编辑；不能时写入本地化原因。
    fn edit_ready(&mut self) -> Option<(PathBuf, zex_app::OutputFormat)> {
        if self.cancel.is_some() {
            self.error = Some(t(self.settings.language, Key::CompressBusy).to_owned());
            return None;
        }
        let listing = self.listing.as_ref()?;
        let archive = listing.path.clone();
        let encrypted = listing.entries.iter().any(|entry| entry.encrypted);
        if encrypted {
            self.error = Some(t(self.settings.language, Key::EditEncrypted).to_owned());
            return None;
        }
        let Some(format) = format_for_archive(&archive) else {
            self.error = Some(t(self.settings.language, Key::EditUnsupported).to_owned());
            return None;
        };
        Some((archive, format))
    }

    fn begin_rename(&mut self, from: String) {
        if from.is_empty() || self.edit_ready().is_none() {
            return;
        }
        self.rename_prompt = Some(RenamePrompt {
            to: from.clone(),
            from,
            error: None,
        });
    }

    fn begin_delete(&mut self, path: String) {
        if path.is_empty() || self.edit_ready().is_none() {
            return;
        }
        self.delete_confirm = Some(path);
    }

    fn start_edit(&mut self, operation: EditOperation) {
        let Some((archive, format)) = self.edit_ready() else {
            return;
        };
        let request = EditRequest {
            archive,
            format,
            level: CompressionLevel::Normal,
            encoding: self.encoding_hint.clone(),
            operation,
        };
        let cancel = CancelToken::new();
        self.cancel = Some(cancel.clone());
        self.edit = Some(EditUiState::default());
        let _ = self.command_tx.send(Command::Edit { request, cancel });
    }

    /// 双击条目：嵌套压缩包开新窗口，可执行文件先确认，普通文件直接打开。
    fn handle_entry_activation(&mut self, path: String) {
        if is_supported_archive(Path::new(&path)) {
            self.dispatch_entry(path, EntryOpenMode::NewWindow);
        } else if is_executable_entry(&path) {
            self.entry_open = Some(OpenExecutablePrompt {
                archive_name: self.archive_name().unwrap_or_default(),
                entry_path: path,
                error: None,
                busy: false,
            });
        } else {
            self.dispatch_entry(path, EntryOpenMode::Temp);
        }
    }

    /// 询问框选完后再把主窗口放大到正常尺寸。
    fn reveal_main_window(&mut self, ctx: &egui::Context) {
        if !self.startup_ask {
            return;
        }
        self.startup_ask = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(egui::vec2(
            860.0, 520.0,
        )));
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(1000.0, 640.0)));
        if let Some(monitor) = ctx.input(|input| input.viewport().monitor_size) {
            let position = ((monitor - egui::vec2(1000.0, 640.0)) / 2.0).max(egui::Vec2::ZERO);
            ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(
                position.x, position.y,
            )));
        }
    }

    /// 勾选「记住」后，把本次选择写回打开压缩包时的默认动作。
    fn remember_double_click(&mut self, action: DoubleClickAction) {
        self.settings.double_click.default_action = action;
        let _ = save_settings(&settings_path(), &self.settings);
    }

    /// 询问框里选择「打开列表」或取消时，都直接加载归档，避免留下空窗口。
    fn open_ask_archive(&mut self, path: PathBuf) {
        let request = OpenRequest {
            path,
            password: None,
            encoding: encoding_slug(self.settings.default_encoding).map(str::to_owned),
        };
        self.open_request = Some(request.clone());
        let _ = self.command_tx.send(Command::OpenPath(request));
    }

    fn show_overlays(&mut self, ctx: &egui::Context) {
        if self.close_confirm {
            let mut confirm = false;
            let mut cancel = false;
            egui::Window::new(t(self.settings.language, Key::Close))
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(360.0);
                    ui.label(t(self.settings.language, Key::CloseWhileBusy));
                    ui.horizontal(|ui| {
                        if ui
                            .button(t(self.settings.language, Key::CloseAnyway))
                            .clicked()
                        {
                            confirm = true;
                        }
                        if ui
                            .button(t(self.settings.language, Key::CloseCancel))
                            .clicked()
                        {
                            cancel = true;
                        }
                    });
                });
            if confirm {
                self.close_confirm = false;
                self.allow_close = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else if cancel {
                self.close_confirm = false;
            }
        }

        if self.pending_shell_disable {
            let mut confirm = false;
            let mut cancel = false;
            egui::Window::new(t(self.settings.language, Key::ShellIntegration))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(360.0);
                    ui.label(t(self.settings.language, Key::ShellDefaultWarning));
                    ui.horizontal(|ui| {
                        if ui
                            .button(t(self.settings.language, Key::StillDisable))
                            .clicked()
                        {
                            confirm = true;
                        }
                        if ui.button(t(self.settings.language, Key::Cancel)).clicked() {
                            cancel = true;
                        }
                    });
                });
            if confirm {
                self.pending_shell_disable = false;
                self.settings.file_associations = false;
                let _ = zex_app::unregister_file_associations();
                let _ = save_settings(&settings_path(), &self.settings);
            } else if cancel {
                self.pending_shell_disable = false;
            }
        }

        if let Some(edit) = &self.edit {
            let language = self.settings.language;
            let mut cancel = false;
            let mut dismiss = false;
            egui::Window::new(t(
                language,
                if edit.done {
                    Key::EditDone
                } else {
                    Key::EditRunning
                },
            ))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width(380.0);
                if edit.done {
                    ui.label(format!("{}: {}", t(language, Key::Entries), edit.entries));
                } else {
                    ui.label(if edit.current.is_empty() {
                        t(language, Key::CompressPreparing)
                    } else {
                        edit.current.as_str()
                    });
                }
                ui.add(egui::ProgressBar::new(edit.fraction()).show_percentage());
                if edit.total > 0 {
                    ui.label(format!(
                        "{} / {}",
                        format_bytes(Some(edit.processed)),
                        format_bytes(Some(edit.total))
                    ));
                }
                if edit.done {
                    if ui.button(t(language, Key::Close)).clicked() {
                        dismiss = true;
                    }
                } else if ui.button(t(language, Key::Cancel)).clicked() {
                    cancel = true;
                }
            });
            if dismiss {
                self.edit = None;
            }
            if cancel {
                if let Some(token) = &self.cancel {
                    token.cancel();
                }
            }
        }

        if let Some(mut prompt) = self.rename_prompt.take() {
            match show_rename_prompt(ctx, &mut prompt, self.settings.language) {
                RenameAction::Submit => match validate_rename(&prompt.from, &prompt.to) {
                    Ok(to) => self.start_edit(EditOperation::Rename {
                        from: prompt.from.clone(),
                        to,
                    }),
                    Err(error) => {
                        prompt.error = Some(error);
                        self.rename_prompt = Some(prompt);
                    }
                },
                RenameAction::Cancel => {}
                RenameAction::None => self.rename_prompt = Some(prompt),
            }
        }

        if let Some(path) = self.delete_confirm.take() {
            match show_delete_confirm(ctx, &path, self.settings.language) {
                DeleteAction::Confirm => {
                    self.start_edit(EditOperation::Delete { paths: vec![path] })
                }
                DeleteAction::Cancel => {}
                DeleteAction::None => self.delete_confirm = Some(path),
            }
        }

        match show_progress(
            ctx,
            &mut self.extract,
            self.settings.language,
            self.task_mode,
        ) {
            ProgressAction::Cancel => {
                if let Some(cancel) = &self.cancel {
                    cancel.cancel();
                }
            }
            ProgressAction::Retry => {
                if let Some(request) = self.last_extract_request.clone() {
                    // 重试成功后恢复自动关闭语义。
                    self.shell_keep_open = false;
                    self.shell_had_failure = false;
                    self.send_extract(request, self.extract_open_folder);
                }
            }
            ProgressAction::OpenFolder => {
                if let Some(dest) = self.last_extract_dest.clone() {
                    let _ = self.command_tx.send(Command::OpenShell(dest));
                }
            }
            ProgressAction::ViewLog => {
                let _ = self.command_tx.send(Command::OpenShell(error_log_path()));
            }
            ProgressAction::Close => {
                let expired = self.extract.done
                    && self
                        .extract
                        .countdown
                        .is_some_and(|remaining| remaining <= 0.0);
                let should_exit = expired
                    && self.shell_auto_close
                    && self.shell_queue.is_empty()
                    && !self.shell_had_failure
                    && !self.shell_keep_open;
                self.extract = ExtractUiState::default();
                if should_exit || self.task_mode {
                    self.close_after_shell = true;
                } else {
                    self.start_next_shell();
                }
            }
            ProgressAction::None => {}
        }

        match show_create_progress(ctx, &self.create, self.settings.language, self.task_mode) {
            CreateProgressAction::Cancel => {
                if let Some(cancel) = &self.cancel {
                    cancel.cancel();
                }
            }
            CreateProgressAction::OpenFolder => {
                if let Some(output) = &self.create.output {
                    let folder = output
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| output.clone());
                    let _ = self.command_tx.send(Command::OpenShell(folder));
                }
            }
            CreateProgressAction::OpenArchive => {
                if let Some(output) = self.create.output.clone() {
                    let request = OpenRequest {
                        path: output,
                        password: None,
                        // 新建的归档统一写 UTF-8，避免沿用旧的默认编码。
                        encoding: None,
                    };
                    self.open_request = Some(request.clone());
                    let _ = self.command_tx.send(Command::OpenPath(request));
                    self.create = CreateUiState::default();
                }
            }
            CreateProgressAction::Dismiss => {
                self.create = CreateUiState::default();
                if self.task_mode {
                    self.close_after_shell = true;
                }
            }
            CreateProgressAction::None => {}
        }

        if let Some(mut state) = self.compress.take() {
            match show_compress_dialog(ctx, &mut state, self.task_mode) {
                CompressOutcome::None => self.compress = Some(state),
                CompressOutcome::Cancel => {
                    if self.task_mode {
                        self.close_after_shell = true;
                    }
                }
                CompressOutcome::PickFiles => {
                    if let Some(files) = rfd::FileDialog::new().pick_files() {
                        state.add_sources(files);
                    }
                    self.compress = Some(state);
                }
                CompressOutcome::PickFolder => {
                    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                        state.add_sources(vec![folder]);
                    }
                    self.compress = Some(state);
                }
                CompressOutcome::PickOutput => {
                    let extension = format_extension(state.format);
                    let filter = extension.trim_start_matches('.');
                    let file_name = Path::new(&state.output)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("archive.zip")
                        .to_owned();
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter(filter.to_ascii_uppercase(), &[filter])
                        .set_file_name(file_name)
                        .save_file()
                    {
                        state.output = path.display().to_string();
                        state.output_auto = false;
                        state.overwrite_pending = false;
                        state.error = None;
                    }
                    self.compress = Some(state);
                }
                CompressOutcome::Start(request) => {
                    if self.cancel.is_some() {
                        state.error = Some(t(self.settings.language, Key::CompressBusy).to_owned());
                        self.compress = Some(state);
                    } else {
                        let cancel = CancelToken::new();
                        self.cancel = Some(cancel.clone());
                        self.create = CreateUiState {
                            running: true,
                            append: state.append_to.is_some(),
                            ..CreateUiState::default()
                        };
                        let _ = self.command_tx.send(Command::Create {
                            request: *request,
                            cancel,
                        });
                    }
                }
            }
        }

        if let Some(mut prompt) = self.password.take() {
            match show_password_prompt(ctx, &mut prompt) {
                PasswordAction::Submit(password) => {
                    let mut request = prompt.request;
                    request.password = Some(password);
                    self.extract = ExtractUiState {
                        running: true,
                        started_at: Some(Instant::now()),
                        ..ExtractUiState::default()
                    };
                    self.last_extract_request = Some(request.clone());
                    self.last_extract_dest = Some(request.dest.clone());
                    let cancel = CancelToken::new();
                    self.cancel = Some(cancel.clone());
                    let _ = self.command_tx.send(Command::Extract {
                        request,
                        open_folder_after: self.extract_open_folder,
                        cancel,
                    });
                }
                PasswordAction::Cancel => {
                    self.shell_queue.clear();
                    self.drop_queue.clear();
                }
                PasswordAction::None => {
                    self.password = Some(prompt);
                }
            }
        }

        if let Some(mut prompt) = self.open_password.take() {
            match show_open_password(ctx, &mut prompt) {
                OpenPasswordAction::Submit(password) => {
                    prompt.request.password = Some(password);
                    self.open_request = Some(prompt.request.clone());
                    let _ = self.command_tx.send(Command::OpenPath(prompt.request));
                }
                OpenPasswordAction::Cancel => {
                    self.pending_append = None;
                }
                OpenPasswordAction::None => {
                    self.open_password = Some(prompt);
                }
            }
        }

        if let Some(mut prompt) = self.entry_password.take() {
            match show_entry_password(ctx, &mut prompt) {
                EntryPasswordAction::Submit(password) => {
                    prompt.request.password = Some(password);
                    self.dispatch_entry_request(prompt.request);
                }
                EntryPasswordAction::Cancel => {}
                EntryPasswordAction::None => {
                    self.entry_password = Some(prompt);
                }
            }
        }

        if let Some(mut prompt) = self.entry_open.take() {
            match show_open_executable(ctx, &prompt) {
                OpenExecutableAction::RunInTemp => {
                    let entry_path = prompt.entry_path.clone();
                    prompt.busy = true;
                    self.dispatch_entry(entry_path, EntryOpenMode::Temp);
                    self.entry_open = Some(prompt);
                }
                OpenExecutableAction::RunInFolder => {
                    let entry_path = prompt.entry_path.clone();
                    prompt.busy = true;
                    if let Some(listing) = self.listing.as_ref() {
                        let _ = self.command_tx.send(Command::OpenEntryInFolder {
                            archive: listing.path.clone(),
                            entry: entry_path,
                            password: None,
                            encoding: self.encoding_hint.clone(),
                        });
                    }
                    self.entry_open = Some(prompt);
                }
                OpenExecutableAction::Cancel => {}
                OpenExecutableAction::None => {
                    self.entry_open = Some(prompt);
                }
            }
        }

        if let Some(mut ask) = self.ask.take() {
            let mut prompt = AskPrompt {
                archive: ask.path.display().to_string(),
                here_dest: ask.here_dest.display().to_string(),
                folder_dest: ask.folder_dest.display().to_string(),
                conflict: ask.conflict,
                encoding: ask.encoding,
                open_folder_after: ask.open_folder_after,
                choice: ask.choice,
                remember: ask.remember,
                centered: ask.centered,
            };
            let action = if self.startup_ask {
                show_ask_startup(ctx, &mut prompt)
            } else {
                show_ask_prompt(ctx, &mut prompt)
            };
            match action {
                AskAction::Confirm(confirmation) => {
                    self.reveal_main_window(ctx);
                    if prompt.remember {
                        let action = match confirmation.choice {
                            AskChoice::ExtractHere => DoubleClickAction::ExtractHere,
                            AskChoice::ExtractToFolder => DoubleClickAction::ExtractToFolder,
                        };
                        self.remember_double_click(action);
                    }
                    let dest = match confirmation.choice {
                        AskChoice::ExtractHere => ask.here_dest,
                        AskChoice::ExtractToFolder => ask.folder_dest,
                    };
                    self.start_extract_with(
                        ask.path,
                        dest,
                        confirmation.conflict,
                        confirmation.encoding,
                        confirmation.open_folder_after,
                    );
                }
                AskAction::OpenList => {
                    self.reveal_main_window(ctx);
                    if prompt.remember {
                        self.remember_double_click(DoubleClickAction::Open);
                    }
                    self.open_ask_archive(ask.path);
                }
                AskAction::Cancel => {
                    // 取消不保存这次选择，直接退出当前实例。
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                AskAction::None => {
                    ask.conflict = prompt.conflict;
                    ask.encoding = prompt.encoding;
                    ask.open_folder_after = prompt.open_folder_after;
                    ask.choice = prompt.choice;
                    ask.remember = prompt.remember;
                    ask.centered = prompt.centered;
                    self.ask = Some(ask);
                }
            }
        }
    }

    /// 拦截关闭请求：有任务或队列未清空时先弹确认。
    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if self.allow_close {
            return;
        }
        if !ctx.input(|input| input.viewport().close_requested()) {
            return;
        }
        let running = self.cancel.is_some() || self.extract.running || self.create.running;
        if should_confirm_close(running, self.shell_queue.len()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.close_confirm = true;
        }
    }

    fn draw(&mut self, ui: &mut egui::Ui) {
        self.handle_close_request(ui.ctx());
        self.drain_events();
        let dark = ui.ctx().theme() == egui::Theme::Dark;
        if dark != self.dark {
            self.dark = dark;
            apply_theme(ui.ctx(), self.settings.theme);
        }
        let p = palette(ui.ctx());

        // 「先询问」启动时窗口本身就是询问面板，不画主界面背景。
        if self.startup_ask {
            self.show_overlays(ui.ctx());
            return;
        }

        // 外壳/双击发起的解压、压缩任务只显示对话框本身，不画主列表或背景。
        if self.task_mode {
            self.start_next_shell();
            self.show_overlays(ui.ctx());
            self.start_next_drop_extract();
            if self.close_after_shell {
                self.close_after_shell = false;
                self.allow_close = true;
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            }
            return;
        }

        while let Ok(message) = self.forward_rx.try_recv() {
            if message == zex_app::SHOW_SENTINEL {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Visible(true));
            } else if let Some(command) = zex_app::decode_forward(&message) {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
                // 新一批外壳任务开始时清掉上一批的失败/保留状态。
                if self.shell_queue.is_empty() && self.cancel.is_none() {
                    self.shell_keep_open = false;
                    self.shell_had_failure = false;
                }
                self.shell_queue.push_back(command);
            } else {
                self.handle_double_click_path(message);
            }
        }

        let dropped: Vec<PathBuf> = ui.ctx().input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .map(|file| file.path().to_path_buf())
                .collect()
        });
        if !dropped.is_empty() {
            let contains_archive = dropped.iter().any(|path| is_supported_archive(path));
            if self.listing.is_none() && dropped.len() == 1 && is_supported_archive(&dropped[0]) {
                let request = OpenRequest {
                    path: dropped[0].clone(),
                    password: None,
                    encoding: self.encoding_hint.clone(),
                };
                self.open_request = Some(request.clone());
                let _ = self.command_tx.send(Command::OpenPath(request));
            } else if self.listing.is_some() && !contains_archive {
                self.open_append_dialog(dropped);
            } else {
                self.open_new_dialog(dropped);
            }
        }

        self.start_next_shell();
        self.start_next_drop_extract();
        if self.close_after_shell {
            self.close_after_shell = false;
            // shell 自动关闭路径直接退出，不再触发关闭确认。
            self.allow_close = true;
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }

        let brand = self.brand();
        let archive_name = self.archive_name();
        let can_append = self.cancel.is_none()
            && self
                .listing
                .as_ref()
                .is_some_and(|listing| format_for_archive(&listing.path).is_some());
        let encrypted = self
            .listing
            .as_ref()
            .is_some_and(|listing| listing.entries.iter().any(|entry| entry.encrypted));
        let can_edit = self.cancel.is_none()
            && !encrypted
            && self
                .listing
                .as_ref()
                .is_some_and(|listing| format_for_archive(&listing.path).is_some());
        let has_selection = self.selected.is_some();
        let edit_tooltip = if self.listing.is_none() {
            None
        } else if self.cancel.is_some() {
            Some(t(self.settings.language, Key::CompressBusy))
        } else if encrypted {
            Some(t(self.settings.language, Key::EditEncrypted))
        } else if !can_edit {
            Some(t(self.settings.language, Key::EditUnsupported))
        } else if !has_selection {
            Some(t(self.settings.language, Key::EditSelectFirst))
        } else {
            None
        };
        let header_state = HeaderState {
            brand,
            language: self.settings.language,
            archive_name: archive_name.as_deref(),
            can_open: true,
            can_extract: self.listing.is_some() && self.cancel.is_none(),
            can_append,
            can_edit,
            has_selection,
            edit_tooltip,
        };

        egui::Panel::bottom("zx-status")
            .default_size(36.0)
            .min_size(36.0)
            .max_size(36.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::default()
                    .fill(p.panel)
                    .inner_margin(egui::Margin::symmetric(14, 2)),
            )
            .show(ui, |ui| {
                let rect = ui.max_rect();
                ui.painter()
                    .hline(rect.x_range(), rect.top(), egui::Stroke::new(1.0, p.border));
                let status_outcome = {
                    let entries = self
                        .listing
                        .as_ref()
                        .map(|listing| listing.entries.as_slice())
                        .unwrap_or(&[]);
                    show_status_bar(
                        ui,
                        entries,
                        EncodingStatus {
                            requested: self.encoding_hint.as_deref(),
                            used: self.listing.as_ref().map(|l| l.encoding.as_str()),
                        },
                        self.listing.is_some(),
                        &mut self.view_mode,
                        &mut self.settings,
                    )
                };
                if status_outcome.open_settings {
                    self.view = View::Settings;
                }
                if status_outcome.changed {
                    let _ = save_settings(&settings_path(), &self.settings);
                    apply_theme(ui.ctx(), self.settings.theme);
                }
                if let Some(encoding) = status_outcome.reopen_encoding {
                    if let Some(listing) = self.listing.as_ref() {
                        let request = OpenRequest {
                            path: listing.path.clone(),
                            password: None,
                            encoding: encoding_slug(encoding).map(str::to_owned),
                        };
                        self.open_request = Some(request.clone());
                        let _ = self.command_tx.send(Command::OpenPath(request));
                    }
                }
                if let Some(entries) = status_outcome.drop_entries {
                    self.start_drop_extract(entries);
                }
            });

        let mut header_action = HeaderAction::None;
        egui::Panel::top("zx-header")
            .exact_size(HEADER_HEIGHT)
            .frame(
                egui::Frame::default()
                    .fill(p.panel)
                    .inner_margin(egui::Margin::symmetric(14, 0)),
            )
            .show(ui, |ui| {
                header_action = show_header(ui, &header_state);
            });

        match header_action {
            HeaderAction::Open => {
                let _ = self.command_tx.send(Command::OpenDialog);
            }
            HeaderAction::Extract => {
                let selection = self.listing.as_ref().and_then(|listing| {
                    selection_for_extract(self.selected.as_deref(), &listing.entries)
                });
                self.start_extract_dialog(selection);
            }
            HeaderAction::Compress => self.open_new_dialog(Vec::new()),
            HeaderAction::AddToArchive => self.open_append_dialog(Vec::new()),
            HeaderAction::Rename => {
                if let Some(path) = self.selected.clone() {
                    self.begin_rename(path);
                }
            }
            HeaderAction::Delete => {
                if let Some(path) = self.selected.clone() {
                    self.begin_delete(path);
                }
            }
            HeaderAction::Minimize => {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
            HeaderAction::Maximize => {
                let maximized = ui
                    .ctx()
                    .input(|input| input.viewport().maximized)
                    .unwrap_or(false);
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
            }
            HeaderAction::Close => {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            }
            _ => {}
        }

        if matches!(self.view, View::Archive) && self.view_mode == ViewMode::Tree {
            if let Some(listing) = &self.listing {
                let nodes = build_tree(
                    &listing.entries,
                    archive_name.as_deref().unwrap_or("archive"),
                );
                egui::Panel::left("zx-tree")
                    .exact_size(220.0)
                    .resizable(false)
                    .frame(
                        egui::Frame::default()
                            .fill(p.panel)
                            .inner_margin(egui::Margin::symmetric(6, 6)),
                    )
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            show_tree(ui, &nodes, &mut self.expanded, &mut self.current_dir);
                        });
                    });
            }
        }

        let mut navigate = None;

        egui::CentralPanel::default()
            .frame(
                egui::Frame::default()
                    .fill(p.panel)
                    .inner_margin(egui::Margin::same(0)),
            )
            .show(ui, |ui| {
                if matches!(self.view, View::Settings) {
                    let before = self.settings.clone();
                    match show_settings(ui, self.settings.language, &mut self.settings) {
                        SettingsAction::Back => self.view = View::Archive,
                        SettingsAction::Changed => {
                            self.sync_shell_integration(&before);
                            let _ = save_settings(&settings_path(), &self.settings);
                            apply_theme(ui.ctx(), self.settings.theme);
                        }
                        SettingsAction::RepairShell => self.repair_shell(),
                        SettingsAction::OpenDefaultApps => {
                            let _ = zex_app::open_default_apps_settings();
                        }
                        SettingsAction::DisableAllIntegration => {
                            self.disable_all_integration();
                        }
                        SettingsAction::None => {}
                    }
                } else {
                    if let Some(error) = &self.error {
                        ui.colored_label(egui::Color32::from_rgb(200, 60, 60), error);
                    }

                    if let Some(listing) = &self.listing {
                        let archive_name_for_crumbs = archive_name.as_deref().unwrap_or("archive");
                        egui::Frame::default()
                            .inner_margin(egui::Margin::symmetric(12, 0))
                            .show(ui, |ui| {
                                ui.set_height(36.0);
                                ui.horizontal_centered(|ui| {
                                    if let Some(target) = show_breadcrumbs(
                                        ui,
                                        archive_name_for_crumbs,
                                        &self.current_dir,
                                    ) {
                                        navigate = Some(target);
                                    }
                                });
                            });
                        ui.separator();

                        let visible = crate::ui::file_table::entries_in_dir(
                            &listing.entries,
                            &self.current_dir,
                        );
                        match show_file_table(ui, &visible, &self.current_dir, &mut self.selected) {
                            Some(TableActivation::Up) => {
                                navigate = Some(parent_dir(&self.current_dir));
                            }
                            Some(TableActivation::Open(path))
                                if visible
                                    .iter()
                                    .any(|entry| entry.path.as_str() == path && entry.is_dir) =>
                            {
                                navigate = Some(path);
                            }
                            Some(TableActivation::Open(path)) => {
                                self.handle_entry_activation(path);
                            }
                            Some(TableActivation::DragStarted(path)) => {
                                self.selected = Some(path.clone());
                                self.dragging_entry = Some(path);
                            }
                            Some(TableActivation::ContextMenu { path }) => {
                                let position = ui
                                    .ctx()
                                    .pointer_latest_pos()
                                    .unwrap_or_else(|| ui.max_rect().center());
                                self.context_menu = Some(ContextMenuState { path, position });
                            }
                            None => {}
                        }
                    } else {
                        ui.centered_and_justified(|ui| {
                            ui.label("拖入压缩包，或点击「打开」");
                        });
                    }
                }
            });

        if let Some(path) = navigate {
            self.current_dir = path;
            self.selected = None;
        }

        if let Some(menu) = self.context_menu.clone() {
            let entry_is_dir = self
                .listing
                .as_ref()
                .map(|listing| {
                    let visible =
                        crate::ui::file_table::entries_in_dir(&listing.entries, &self.current_dir);
                    visible
                        .iter()
                        .any(|entry| entry.path.as_str() == menu.path && entry.is_dir)
                })
                .unwrap_or(false);
            let language = self.settings.language;
            let mut items: Vec<(&str, usize)> = if entry_is_dir {
                vec![(t(language, Key::Extract), 0)]
            } else {
                vec![(t(language, Key::Open), 0), (t(language, Key::Extract), 1)]
            };
            let edit_base = items.len();
            items.push((t(language, Key::Rename), edit_base));
            items.push((t(language, Key::Delete), edit_base + 1));

            if let Some(chosen) = show_context_menu(ui.ctx(), menu.position, &items) {
                self.context_menu = None;
                if chosen == edit_base {
                    self.begin_rename(menu.path.clone());
                } else if chosen == edit_base + 1 {
                    self.begin_delete(menu.path.clone());
                } else if chosen == 0 && entry_is_dir {
                    self.start_extract_dialog(Some(vec![format!("{}/", menu.path)]));
                } else if chosen == 0 {
                    self.handle_entry_activation(menu.path.clone());
                } else if chosen == 1 {
                    let selection = if entry_is_dir {
                        vec![format!("{}/", menu.path)]
                    } else {
                        vec![menu.path.clone()]
                    };
                    self.start_extract_dialog(Some(selection));
                }
            }
        }

        let ctx = ui.ctx().clone();
        self.show_overlays(&ctx);
        self.maybe_start_system_drag(&ctx);
    }
}

impl eframe::App for ZexApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        enable_native_resize(frame);
        egui::CentralPanel::default()
            .frame(
                egui::Frame::default()
                    .fill(egui::Color32::TRANSPARENT)
                    .inner_margin(egui::Margin::same(0)),
            )
            .show(ui, |ui| self.draw(ui));
    }
}

/// 给无边框窗口补上原生可缩放边框，让 Windows 处理边缘拖动。
fn enable_native_resize(frame: &eframe::Frame) {
    #[cfg(windows)]
    {
        use std::sync::Once;
        use windows_sys::Win32::UI::Shell::SetWindowSubclass;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowLongW, SetWindowLongW, SetWindowPos, GWL_STYLE, SWP_FRAMECHANGED, SWP_NOMOVE,
            SWP_NOSIZE, SWP_NOZORDER, WS_THICKFRAME,
        };

        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let Some(hwnd) = native_window_handle(frame) else {
                return;
            };
            let hwnd = hwnd as *mut std::ffi::c_void;
            unsafe {
                let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
                SetWindowLongW(hwnd, GWL_STYLE, (style | WS_THICKFRAME) as i32);
                SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
                );
                SetWindowSubclass(hwnd, Some(resize_subclass), 1, 0);
            }
        });
    }
}

#[cfg(windows)]
unsafe extern "system" fn resize_subclass(
    hwnd: *mut std::ffi::c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
    _id: usize,
    _data: usize,
) -> isize {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::Shell::DefSubclassProc;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowRect, HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCLIENT, HTLEFT, HTRIGHT, HTTOP,
        HTTOPLEFT, HTTOPRIGHT, WM_NCHITTEST,
    };

    if msg == WM_NCHITTEST {
        let result = DefSubclassProc(hwnd, msg, wparam, lparam);
        if result == HTCLIENT as isize {
            let x = (lparam & 0xffff) as u16 as i16 as i32;
            let y = ((lparam >> 16) & 0xffff) as u16 as i16 as i32;
            let mut rect = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd, &mut rect) != 0 {
                let grip = 8;
                let left = x - rect.left < grip;
                let right = rect.right - x < grip;
                let top = y - rect.top < grip;
                let bottom = rect.bottom - y < grip;
                let hit_test = match (left, right, top, bottom) {
                    (true, _, true, _) => HTTOPLEFT,
                    (_, true, true, _) => HTTOPRIGHT,
                    (true, _, _, true) => HTBOTTOMLEFT,
                    (_, true, _, true) => HTBOTTOMRIGHT,
                    (true, _, _, _) => HTLEFT,
                    (_, true, _, _) => HTRIGHT,
                    (_, _, true, _) => HTTOP,
                    (_, _, _, true) => HTBOTTOM,
                    _ => HTCLIENT,
                };
                if hit_test != HTCLIENT {
                    return hit_test as isize;
                }
            }
        }
        return result;
    }

    DefSubclassProc(hwnd, msg, wparam, lparam)
}

/// 取 eframe 窗口的原生 HWND。
fn native_window_handle(frame: &eframe::Frame) -> Option<isize> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    match frame.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd.get()),
        _ => None,
    }
}

fn current_shell_paths(need_dll: bool) -> Option<zex_app::ShellPaths> {
    let exe = std::env::current_exe().ok()?;
    let dll = exe.with_file_name(format!("zex-shell-win-{}.dll", env!("CARGO_PKG_VERSION")));
    if need_dll && !dll.exists() {
        return None;
    }
    Some(zex_app::ShellPaths { exe, dll })
}

fn conflict_policy(conflict: ConflictSetting) -> ConflictPolicy {
    match conflict {
        ConflictSetting::Overwrite => ConflictPolicy::Overwrite,
        ConflictSetting::Skip => ConflictPolicy::Skip,
    }
}

/// 错误日志路径：与设置同目录的 `error.log`。
fn error_log_path() -> PathBuf {
    settings_path().with_file_name("error.log")
}

fn archive_stem(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("archive");
    for suffix in [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"] {
        if let Some(stem) = name.strip_suffix(suffix) {
            return stem.to_owned();
        }
    }
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("archive")
        .to_owned()
}

/// 编辑错误中格式与加密两类需要比「追加」更准确的文案。
fn edit_error_text(language: LanguageSetting, error: &zex_app::CreateError) -> String {
    match error {
        zex_app::CreateError::UnsupportedFormat(_) => t(language, Key::EditUnsupported).to_owned(),
        zex_app::CreateError::EncryptedAppend => t(language, Key::EditEncrypted).to_owned(),
        zex_app::CreateError::DuplicateEntry(name) => {
            format!("{}{name}", t(language, Key::EditDuplicate))
        }
        zex_app::CreateError::InvalidName(_) => t(language, Key::EditInvalidPath).to_owned(),
        _ => error_text(language, error),
    }
}

fn encoding_slug(encoding: EncodingSetting) -> Option<&'static str> {
    match encoding {
        EncodingSetting::Auto => None,
        EncodingSetting::Utf8 => Some("utf-8"),
        EncodingSetting::Gbk => Some("gbk"),
        EncodingSetting::Big5 => Some("big5"),
        EncodingSetting::ShiftJis => Some("shift-jis"),
        EncodingSetting::Cp437 => Some("cp437"),
    }
}

/// 应用内投放的目标目录：归档所在文件夹；没有父目录时用当前目录。
fn drop_target_dir(archive: &Path) -> PathBuf {
    archive
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 条目是否是目录；目录条目可能没有显式记录，需要从更深路径推断。
fn entry_is_dir(entries: &[zex_core::Entry], path: &str) -> bool {
    entries
        .iter()
        .any(|entry| entry.is_dir && entry.path.as_str() == path)
        || entries
            .iter()
            .any(|entry| under_dir(entry.path.as_str(), path))
}

/// 顶部「解压」按钮：有选中项时只解压选中项，否则解压整个归档。
fn selection_for_extract(
    selected: Option<&str>,
    entries: &[zex_core::Entry],
) -> Option<Vec<String>> {
    let path = selected?;
    if entries.iter().any(|entry| entry.path.as_str() == path) {
        Some(vec![entry_selection(entries, path)])
    } else {
        None
    }
}

fn ask_state_for(path: &Path, settings: &Settings) -> AskState {
    let decision = resolve_double_click(&settings.double_click, path, None);
    let here_dest = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let folder_dest = here_dest.join(archive_stem(path));
    AskState {
        path: path.to_path_buf(),
        here_dest,
        folder_dest,
        conflict: decision.conflict,
        encoding: decision.encoding,
        open_folder_after: decision.open_folder_after,
        choice: None,
        remember: false,
        centered: false,
    }
}

/// 解压选择使用结尾 `/` 表示目录。
fn entry_selection(entries: &[zex_core::Entry], path: &str) -> String {
    if entry_is_dir(entries, path) {
        format!("{path}/")
    } else {
        path.to_owned()
    }
}

/// 拖出条目的未压缩总大小；目录会汇总其下所有文件。
fn entry_total_bytes(entries: &[zex_core::Entry], path: &str) -> u64 {
    if entry_is_dir(entries, path) {
        entries
            .iter()
            .filter(|entry| {
                !entry.is_dir
                    && (entry.path.as_str() == path || under_dir(entry.path.as_str(), path))
            })
            .filter_map(|entry| entry.size)
            .fold(0u64, u64::saturating_add)
    } else {
        entries
            .iter()
            .find(|entry| entry.path.as_str() == path)
            .and_then(|entry| entry.size)
            .unwrap_or(0)
    }
}

/// `path` 是否严格位于目录 `dir` 下。
fn under_dir(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// 默认只展开压缩包根节点。
fn first_level_dirs(_listing: &ArchiveListing) -> HashSet<String> {
    HashSet::from([String::new()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use zex_core::{ArcPath, Entry, MtimeKind};

    fn entry(path: &str, is_dir: bool, size: Option<u64>) -> Entry {
        Entry {
            path: ArcPath::parse(path).unwrap(),
            size,
            compressed: None,
            mtime: None,
            mtime_kind: MtimeKind::Unix,
            is_dir,
            encrypted: false,
        }
    }

    #[test]
    fn drop_target_is_the_archive_parent() {
        let archive = PathBuf::from("nested").join("a.zip");
        assert_eq!(drop_target_dir(&archive), PathBuf::from("nested"));
        assert_eq!(drop_target_dir(Path::new("a.zip")), PathBuf::from("."));
    }

    #[test]
    fn header_extract_uses_the_selected_entry() {
        let entries = vec![
            entry("docs", true, None),
            entry("docs/a.txt", false, Some(4)),
            entry("readme.txt", false, Some(1)),
        ];
        assert_eq!(
            selection_for_extract(Some("docs/a.txt"), &entries),
            Some(vec!["docs/a.txt".to_owned()])
        );
        assert_eq!(
            selection_for_extract(Some("docs"), &entries),
            Some(vec!["docs/".to_owned()])
        );
        assert_eq!(selection_for_extract(None, &entries), None);
        assert_eq!(selection_for_extract(Some("missing"), &entries), None);
    }

    #[test]
    fn directory_selection_uses_a_trailing_slash() {
        let entries = vec![
            entry("docs/a.txt", false, Some(4)),
            entry("docs/nested/b.txt", false, Some(6)),
            entry("readme.txt", false, Some(1)),
        ];
        assert_eq!(entry_selection(&entries, "docs"), "docs/");
        assert_eq!(entry_selection(&entries, "readme.txt"), "readme.txt");
    }

    #[test]
    fn directory_total_includes_only_its_own_files() {
        let entries = vec![
            entry("docs/a.txt", false, Some(4)),
            entry("docs/nested/b.txt", false, Some(6)),
            entry("docs-note.txt", false, Some(50)),
            entry("readme.txt", false, Some(1)),
        ];
        assert_eq!(entry_total_bytes(&entries, "docs"), 10);
        assert_eq!(entry_total_bytes(&entries, "readme.txt"), 1);
    }
}
