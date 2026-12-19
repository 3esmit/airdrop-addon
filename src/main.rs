#![windows_subsystem = "windows"]

mod airdrop;
mod awdl;
mod ble;
mod dialog;
mod profile;
mod receive_policy;
mod receive_status;
mod receive_ui;
mod tls;

use anyhow::{Context, Result, bail, ensure};
use dialog::{Dialog, Wait};
use receive_policy::Policy;
use std::ffi::{OsStr, OsString};
use std::fs::{File, TryLockError};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW, GetVolumePathNameW};
use windows::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};
use windows::core::{HRESULT, PCWSTR, w};
use profile::Profile;
use receive_ui::{choose_destination, preferences, receive_session};

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Open,
    Send(PathBuf),
    SendMany(Vec<PathBuf>),
    Receive(PathBuf),
    ReceiveSession(Policy),
    Preferences,
}

fn arguments(mut args: impl Iterator<Item = OsString>) -> Result<(Action, Language, Option<u32>)> {
    let mut action = Action::Open;
    let mut language = Language::English;
    let mut owner = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--send" | "--receive") if action == Action::Open => {
                let path = PathBuf::from(args.next().context("Provide a file or folder path.")?);
                ensure!(path.is_absolute(), "Provide an absolute file or folder path.");
                action = if arg == "--send" { Action::Send(path) } else { Action::Receive(path) };
            }
            Some("--send") if matches!(action, Action::Send(_) | Action::SendMany(_)) => {
                let path = PathBuf::from(args.next().context("Provide a file or folder path.")?);
                ensure!(path.is_absolute(), "Provide an absolute file or folder path.");
                action = match action {
                    Action::Send(first) => Action::SendMany(vec![first, path]),
                    Action::SendMany(mut files) => {
                        ensure!(files.len() < 64, "Select at most 64 AirDrop items.");
                        files.push(path);
                        Action::SendMany(files)
                    }
                    _ => unreachable!(),
                };
            }
            Some("--receive-everyone") if action == Action::Open => action = Action::ReceiveSession(Policy::Everyone),
            Some("--receive-trusted") if action == Action::Open => action = Action::ReceiveSession(Policy::Trusted),
            Some("--receive-prompted") if action == Action::Open => action = Action::ReceiveSession(Policy::Ask),
            Some("--preferences") if action == Action::Open => action = Action::Preferences,
            Some("--shell-owner") if owner.is_none() => {
                let arg = args.next().context("Missing shell process ID.")?;
                let pid = arg.to_str().context("Invalid shell process ID.")?.parse::<u32>()?;
                ensure!(pid != 0 && pid != std::process::id(), "Invalid shell process ID.");
                owner = Some(pid);
            }
            Some("--lang") => {
                let code = args.next().context("Missing language code.")?;
                let code = code.to_string_lossy();
                language = match code.split(['-', '_']).next() {
                    Some("pt") => Language::Portuguese,
                    Some("tr") => Language::Turkish,
                    _ => Language::English,
                };
            }
            // The native dialog follows the Windows system theme.
            Some("--theme") => {
                let theme = args.next().context("Missing theme.")?;
                ensure!(matches!(theme.to_str(), Some("system" | "light" | "dark" | "black")), "Invalid theme.");
            }
            _ => bail!("Invalid AirDrop command."),
        }
    }
    ensure!(action != Action::ReceiveSession(Policy::Ask) || owner.is_some(),
        "Continuous prompted receiving needs a RustyFiles shell session.");
    Ok((action, language, owner))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Language { English, Portuguese, Turkish }

impl Language {
    fn text(self, en: &'static str, pt: &'static str, tr: &'static str) -> &'static str {
        match self { Self::English => en, Self::Portuguese => pt, Self::Turkish => tr }
    }
}

fn reserve_action(directory: &Path, action: &Action) -> Result<File> {
    let (name, busy) = match action {
        Action::Open => ("launcher.lock", "The AirDrop menu is already open."),
        Action::Preferences => ("settings.lock", "AirDrop settings are already open."),
        Action::Send(_) | Action::SendMany(_) => ("send.lock", "An AirDrop send is already in progress."),
        Action::Receive(_) | Action::ReceiveSession(_) => ("receive.lock", "AirDrop is already receiving in this profile."),
    };
    let lock = profile::lock_file(directory, name)?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => bail!(busy),
        Err(TryLockError::Error(error)) => Err(error).context("Could not reserve the AirDrop window"),
    }
}

fn check_previous_version(name: PCWSTR) -> Result<()> {
    // An update can leave a running older version behind. It saves the entire
    // profile without the new lock, so wait for that window to be closed first.
    match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, name) } {
        Ok(handle) => {
            unsafe { CloseHandle(handle)? };
            bail!("Close the previous AirDrop version before opening this one.");
        }
        Err(error) if error.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0) => Ok(()),
        Err(error) => Err(error).context("Could not check for the previous AirDrop version"),
    }
}

fn open_ui(lang: Language, link: Option<&awdl::Link>, shell: bool) -> Result<Action> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    let Some(link) = link else {
        let result = dialog::ask(Dialog {
            heading: t("AirDrop link unavailable", "Conexão AirDrop indisponível", "AirDrop bağlantısı kullanılamıyor"),
            detail: t(
                "Start a compatible AWDL bridge and reopen AirDrop. See the add-on documentation for the experimental Windows radio setup.",
                "Inicie uma ponte AWDL compatível e reabra o AirDrop. Consulte a documentação do complemento para configurar o rádio experimental no Windows.",
                "Uyumlu bir AWDL köprüsü başlatın ve AirDrop’u yeniden açın. Windows için deneysel radyo kurulumu eklenti belgelerinde açıklanır.",
            ),
            buttons: &[t("AirDrop settings", "Configurações do AirDrop", "AirDrop ayarları")], choices: &[],
        })?;
        return Ok(if result.is_some() { Action::Preferences } else { Action::Open });
    };
    let caption = format!("{}\n{}", t("Connected via", "Conectado via", "Bağlı arabirim"), link.alias);
    let actions = [
        t("Send files…", "Enviar arquivos…", "Dosyaları gönder…"),
        t("Send a folder…", "Enviar uma pasta…", "Klasör gönder…"),
        if shell { t("Stay visible and ask…", "Ficar visível e pedir confirmação…", "Görünür kal ve onay iste…") }
            else { t("Receive and ask…", "Receber com confirmação…", "Onay isteyerek al…") },
        t("Always accept trusted devices…", "Aceitar sempre de dispositivos confiáveis…", "Güvenilen aygıtları otomatik kabul et…"),
        t("Auto-accept Everyone for 10 minutes…", "Aceitar de todos por 10 minutos…", "Herkesi 10 dakika otomatik kabul et…"),
        t("AirDrop settings", "Configurações do AirDrop", "AirDrop ayarları"),
    ];
    Ok(match dialog::ask(Dialog { heading: "AirDrop", detail: &caption, buttons: &actions, choices: &[] })? {
        Some((0, _)) => rfd::FileDialog::new().pick_files().map_or(Action::Open, Action::SendMany),
        Some((1, _)) => rfd::FileDialog::new().pick_folder().map_or(Action::Open, Action::Send),
        Some((2, _)) if shell => Action::ReceiveSession(Policy::Ask),
        Some((2, _)) => choose_destination(&Profile::load()?).map_or(Action::Open, Action::Receive),
        Some((3, _)) => Action::ReceiveSession(Policy::Trusted),
        Some((4, _)) => Action::ReceiveSession(Policy::Everyone),
        Some((5, _)) => Action::Preferences,
        _ => Action::Open,
    })
}

fn choose_link(lang: Language, mut links: Vec<awdl::Link>) -> Result<Option<awdl::Link>> {
    if links.len() <= 1 { return Ok(links.pop()); }
    let names: Vec<_> = links.iter().map(|link| link.alias.clone()).collect();
    let buttons = [lang.text("Continue", "Continuar", "Devam et")];
    let choice = dialog::ask(Dialog {
        heading: lang.text("Choose an AirDrop link", "Escolha uma conexão AirDrop", "AirDrop bağlantısını seçin"),
        detail: "", buttons: &buttons, choices: &names,
    })?;
    Ok(choice.and_then(|(_, index)| index).and_then(|i| links.into_iter().nth(i)))
}

fn volume(path: &Path) -> Result<[u16; 261]> {
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut root = [0; 261];
    unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut root)?; }
    // Only fixed, removable and RAM disks. GetVolumePathNameW resolves mapped
    // drives and mount points, so checking the drive letter alone is insufficient.
    ensure!(matches!(unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) }, 2 | 3 | 6), "Choose a local file or folder.");
    Ok(root)
}

fn validate(path: &Path, send: bool) -> Result<PathBuf> {
    let meta = path.symlink_metadata()?;
    // Reject symlinks, cloud placeholders and other reparse points.
    ensure!(meta.file_attributes() & 0x400 == 0, "Choose a regular local file or folder.");
    ensure!(meta.is_dir() || (send && meta.is_file()), "Choose a regular local file or folder.");
    let root = volume(path)?;
    let canonical = path.canonicalize()?;
    volume(&canonical)?;
    if !send {
        let mut flags = 0;
        unsafe { GetVolumeInformationW(PCWSTR(root.as_ptr()), None, None, None, Some(&mut flags), None)?; }
        ensure!(flags & 0x4_0000 != 0, "Choose a destination that can mark downloaded files, such as an NTFS folder.");
    }
    Ok(canonical)
}

fn mark_download(path: &Path) -> Result<()> {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    std::fs::write(stream, b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=airdrop://nearby\r\n")?;
    Ok(())
}

enum Event {
    Offer { peers: Vec<String>, name: String, reply: SyncSender<Option<usize>>, deadline: Instant },
    Done(Result<Option<PathBuf>>),
}

fn transfer(link: awdl::Link, action: Action, shell_owner: Option<u32>, events: &mpsc::Sender<Event>) -> Result<Option<PathBuf>> {
    let (targets, send) = match action {
        Action::Send(file) => (vec![file], true),
        Action::SendMany(files) => (files, true),
        Action::Receive(folder) => (vec![folder], false),
        _ => return Ok(None),
    };
    let identity = Profile::identity()?;
    let paths = targets.iter().map(|path| validate(path, send)).collect::<Result<Vec<_>>>()?;
    let path = paths.first().context("Choose an AirDrop item.")?;
    ensure!(link.is_current(), "The AirDrop link changed. Reopen AirDrop.");
    let confirm = |peers: &[String], name: &str| {
        let (reply, answer) = mpsc::sync_channel(1);
        let deadline = Instant::now() + Duration::from_secs(60);
        events.send(Event::Offer { peers: peers.to_vec(), name: name.to_owned(), reply, deadline }).ok()?;
        let selected = answer.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()??;
        link.is_current().then_some(selected)
    };
    if send {
        let wake = ble::airdrop_wake().ok();
        let picked = paths.iter().take(5).map(|path| path.file_name().and_then(OsStr::to_str).context("Invalid file name."))
            .collect::<Result<Vec<_>>>()?.join("\n");
        let picked = if paths.len() <= 5 { picked } else { format!("{picked}\n+{}", paths.len() - 5) };
        let sent = airdrop::send(&link.alias, link.address, &paths, &identity, |peers| {
            drop(wake);
            confirm(peers, &picked)
        })?;
        if sent {
            Profile::record_transfer(path.clone(), true, paths.len());
        }
        Ok(sent.then(|| path.clone()))
    } else {
        let timer = receive_policy::Window::new(Instant::now(), Duration::from_secs(60));
        let mut saved = None;
        let owner = shell_owner.map(receive_status::Owner::open).transpose()?;
        let keep_open = || owner.as_ref().is_none_or(|owner| owner.running());
        let session = airdrop::Receiver { identity: &identity, window: &timer, authenticate_senders: false, repeat: false, keep_open: &keep_open };
        airdrop::receive(&link.alias, link.address, &path, session,
            |peer, name, _| {
                timer.active(Instant::now(), receive_policy::windows_unlocked()) && link.is_current()
                    && confirm(&[peer.to_owned()], name).is_some()
            }, mark_download, |file| { saved = Some(file); Ok(()) })?;
        if let Some(file) = &saved {
            Profile::record_transfer(file.clone(), false, 1);
        }
        Ok(saved)
    }
}

fn perform(lang: Language, link: awdl::Link, action: Action, shell_owner: Option<u32>) -> Result<()> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    let (send, destination) = match &action {
        Action::Send(_) | Action::SendMany(_) => (true, None),
        Action::Receive(path) => (false, Some(path.clone())),
        _ => return Ok(()),
    };
    let waiting = if send {
        t("Looking for nearby devices…", "Procurando dispositivos próximos…", "Yakındaki aygıtlar aranıyor…")
    } else {
        t("Waiting for a file for up to 60 seconds…", "Aguardando um arquivo por até 60 segundos…", "60 saniyeye kadar dosya bekleniyor…")
    };
    let (events, inbox) = mpsc::channel();
    std::thread::Builder::new().name("airdrop-transfer".into()).spawn(move || {
        let result = transfer(link, action, shell_owner, &events);
        let _ = events.send(Event::Done(result));
    })?;
    let event = match dialog::wait(waiting, "", &inbox, true)? {
        Wait::Ready(event) => event,
        // The worker cannot start an upload or open a download before consent.
        Wait::Cancelled => return Ok(()),
        Wait::Disconnected => bail!("The AirDrop worker stopped."),
    };
    let result = match event {
        Event::Done(result) => result,
        Event::Offer { peers, name, reply, deadline } => {
            let heading = if send { t("Choose a recipient", "Escolha o destinatário", "Bir alıcı seçin") }
                else { t("Accept this file?", "Aceitar este arquivo?", "Bu dosya kabul edilsin mi?") };
            let mut detail = format!("{}\n{name}", t("Device names are unverified.", "Os nomes dos dispositivos não foram verificados.", "Aygıt adları doğrulanmadı."));
            if let Some(folder) = destination {
                detail.push_str(&format!("\n\n{}\n{}", peers[0], folder.display()));
            }
            let buttons = if send { [t("Send file", "Enviar arquivo", "Dosya gönder")] }
                else { [t("Accept", "Aceitar", "Kabul et")] };
            let choices = if send { &peers[..] } else { &[] };
            let decision = dialog::ask_until(Dialog { heading, detail: &detail, buttons: &buttons, choices }, Some(deadline))?;
            let choice = decision.and_then(|(_, index)| if send { index } else { Some(0) });
            if Instant::now() >= deadline { bail!("The offer expired."); }
            if reply.send(choice).is_err() { bail!("The offer expired."); }
            match dialog::wait(t("AirDrop transfer", "Transferência AirDrop", "AirDrop aktarımı"), "", &inbox, false)? {
                Wait::Ready(Event::Done(result)) => result,
                _ => bail!("The AirDrop worker stopped."),
            }
        }
    };
    if let Some(path) = result? {
        let title = if send { t("File sent", "Arquivo enviado", "Dosya gönderildi") }
            else { t("File received", "Arquivo recebido", "Dosya alındı") };
        dialog::ask(Dialog { heading: title, detail: &path.to_string_lossy(), buttons: &[], choices: &[] })?;
    }
    Ok(())
}

fn run(action: Action, lang: Language, shell_owner: Option<u32>) -> Result<()> {
    check_previous_version(w!(r"Local\RustyFiles.AirDrop.Addon.v1"))?;
    let directory = profile::directory()?;
    let links = if action == Action::Preferences { Vec::new() } else {
        awdl::links().map_err(|_| anyhow::anyhow!("Windows could not find a ready AWDL link."))?
    };
    let action = if action == Action::Open || (links.is_empty() && action != Action::Preferences) {
        let _launcher = reserve_action(&directory, &Action::Open)?;
        open_ui(lang, links.first(), shell_owner.is_some())?
    } else { action };
    if action == Action::Open { return Ok(()); }
    let _activity = reserve_action(&directory, &action)?;
    if action == Action::Preferences { return preferences(lang); }
    if let Some(link) = choose_link(lang, links)? {
        match action {
            Action::ReceiveSession(policy) => receive_session(lang, link, shell_owner, policy)?,
            _ => perform(lang, link, action, shell_owner)?,
        }
    }
    Ok(())
}

fn main() {
    let (result, lang) = match arguments(std::env::args_os().skip(1)) {
        Ok((action, lang, shell_owner)) => (run(action, lang, shell_owner), lang),
        Err(error) => (Err(error), Language::English),
    };
    if let Err(error) = result {
        let heading = lang.text("AirDrop couldn’t complete the request", "O AirDrop não concluiu a solicitação", "AirDrop isteği tamamlanamadı");
        let detail = format!("{error:#}");
        if dialog::ask(Dialog { heading, detail: &detail, buttons: &[], choices: &[] }).is_err() {
            let caption: Vec<_> = "AirDrop".encode_utf16().chain([0]).collect();
            let body: Vec<_> = detail.encode_utf16().chain([0]).collect();
            unsafe {
                use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
                MessageBoxW(None, PCWSTR(body.as_ptr()), PCWSTR(caption.as_ptr()), MB_ICONERROR);
            }
        }
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_with_spaces_unicode_and_flags_remain_one_argument() {
        let path = r"C:\Share Folder\ação --receive.txt";
        let args = ["--lang", "pt-BR", "--send", path, "--theme", "system"];
        assert_eq!(arguments(args.into_iter().map(OsString::from)).unwrap(),
            (Action::Send(PathBuf::from(path)), Language::Portuguese, None));
    }

    #[test]
    fn rejects_relative_paths_and_multiple_actions() {
        for args in [vec!["--send", "notes.txt"], vec!["--send", r"C:\notes.txt", "--receive", r"C:\Inbox"]] {
            assert!(arguments(args.into_iter().map(OsString::from)).is_err());
        }
    }

    #[test]
    fn trusted_receiving_is_an_explicit_action() -> Result<()> {
        let (action, _, owner) = arguments(["--receive-trusted", "--shell-owner", "4294967295"].into_iter().map(OsString::from))?;
        assert_eq!(action, Action::ReceiveSession(Policy::Trusted));
        assert_eq!(owner, Some(u32::MAX));
        assert!(arguments(["--receive-trusted", "--receive-everyone"].into_iter().map(OsString::from)).is_err());
        Ok(())
    }

    #[test]
    fn repeating_prompted_receiving_requires_an_owner() -> Result<()> {
        let args = ["--receive-prompted", "--shell-owner", "4294967295"];
        let (action, _, owner) = arguments(args.into_iter().map(OsString::from))?;
        assert_eq!(action, Action::ReceiveSession(Policy::Ask));
        assert_eq!(owner, Some(u32::MAX));
        assert!(arguments(["--receive-prompted"].into_iter().map(OsString::from)).is_err());
        Ok(())
    }

    #[test]
    fn a_sender_and_settings_can_open_while_the_receiver_keeps_its_reservation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let folder = temp.path().to_path_buf();
        let receiver = Action::ReceiveSession(Policy::Ask);
        let sender = Action::Send(folder.join("send.txt"));
        let status = receive_status::StatusFile::publish(&folder, Policy::Ask, None)?;

        let receive_lock = reserve_action(&folder, &receiver)?;
        let settings_lock = reserve_action(&folder, &Action::Preferences)?;
        let send_lock = reserve_action(&folder, &sender)?;
        assert!(reserve_action(&folder, &Action::Receive(folder.clone())).is_err());
        assert!(reserve_action(&folder, &sender).is_err());
        assert!(reserve_action(&folder, &Action::Preferences).is_err());
        drop(send_lock);
        let _next_send = reserve_action(&folder, &sender)?;
        assert!(!status.stop_requested());
        assert!(reserve_action(&folder, &receiver).is_err());
        drop(settings_lock);
        drop(receive_lock);
        let _next_receive = reserve_action(&folder, &receiver)?;
        Ok(())
    }

    #[test]
    fn an_open_previous_version_blocks_the_new_addon_until_it_closes() -> Result<()> {
        use windows::Win32::System::Threading::CreateMutexW;

        let name: Vec<u16> = format!(r"Local\RustyFiles.AirDrop.UpgradeTest.{}", std::process::id())
            .encode_utf16().chain([0]).collect();
        let name = PCWSTR(name.as_ptr());
        check_previous_version(name)?;
        let previous = unsafe { CreateMutexW(None, false, name)? };
        let result = check_previous_version(name);
        unsafe { CloseHandle(previous)? };
        assert!(result.is_err());
        check_previous_version(name)
    }

    #[test]
    fn local_volume_preserves_unicode_and_marks_the_download() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let folder = validate(temp.path(), false)?;
        let photo = folder.join("férias 2026.jpg");
        std::fs::write(&photo, b"data")?;
        assert_eq!(validate(&photo, true)?, photo);
        mark_download(&photo)?;
        let mut stream = photo.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        assert!(std::fs::read_to_string(stream)?.contains("ZoneId=3"));
        assert_eq!(std::fs::read(photo)?, b"data");
        Ok(())
    }
}
