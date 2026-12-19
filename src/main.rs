#![windows_subsystem = "windows"]

mod airdrop;
mod awdl;
mod ble;
mod dialog;
mod tls;

use anyhow::{Context, Result, bail, ensure};
use dialog::{Dialog, Wait};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW, GetVolumePathNameW};
use windows::Win32::System::Threading::CreateMutexW;
use windows::core::{PCWSTR, w};

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Open,
    Send(PathBuf),
    Receive(PathBuf),
}

fn arguments(mut args: impl Iterator<Item = OsString>) -> Result<(Action, Language)> {
    let mut action = Action::Open;
    let mut language = Language::English;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--send" | "--receive") if action == Action::Open => {
                let path = PathBuf::from(args.next().context("Provide a file or folder path.")?);
                ensure!(path.is_absolute(), "Provide an absolute file or folder path.");
                action = if arg == "--send" { Action::Send(path) } else { Action::Receive(path) };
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
    Ok((action, language))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Language { English, Portuguese, Turkish }

impl Language {
    fn text(self, en: &'static str, pt: &'static str, tr: &'static str) -> &'static str {
        match self { Self::English => en, Self::Portuguese => pt, Self::Turkish => tr }
    }
}

struct Instance(HANDLE);
impl Instance {
    fn acquire() -> Result<Self> {
        let handle = unsafe { CreateMutexW(None, false, w!(r"Local\RustyFiles.AirDrop.Addon.v1"))? };
        let existing = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let instance = Self(handle);
        ensure!(!existing, "An AirDrop window is already open.");
        Ok(instance)
    }
}
impl Drop for Instance {
    fn drop(&mut self) { let _ = unsafe { CloseHandle(self.0) }; }
}

fn open_ui(lang: Language, link: Option<&awdl::Link>) -> Result<Action> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    let Some(link) = link else {
        dialog::ask(Dialog {
            heading: t("AirDrop link unavailable", "Conexão AirDrop indisponível", "AirDrop bağlantısı kullanılamıyor"),
            detail: t(
                "Start a compatible AWDL bridge and reopen AirDrop. See the add-on documentation for the experimental Windows radio setup.",
                "Inicie uma ponte AWDL compatível e reabra o AirDrop. Consulte a documentação do complemento para configurar o rádio experimental no Windows.",
                "Uyumlu bir AWDL köprüsü başlatın ve AirDrop’u yeniden açın. Windows için deneysel radyo kurulumu eklenti belgelerinde açıklanır.",
            ),
            buttons: &[], choices: &[],
        })?;
        return Ok(Action::Open);
    };
    let caption = format!("{}\n{}", t("Connected via", "Conectado via", "Bağlı arabirim"), link.alias);
    let actions = [t("Send a file…", "Enviar arquivo…", "Dosya gönder…"), t("Receive into a folder…", "Receber em uma pasta…", "Klasöre al…")];
    Ok(match dialog::ask(Dialog { heading: "AirDrop", detail: &caption, buttons: &actions, choices: &[] })? {
        Some((0, _)) => rfd::FileDialog::new().pick_file().map_or(Action::Open, Action::Send),
        Some((1, _)) => rfd::FileDialog::new().pick_folder().map_or(Action::Open, Action::Receive),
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
    ensure!(if send { meta.is_file() } else { meta.is_dir() }, "Choose a regular local file or folder.");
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

fn transfer(link: awdl::Link, action: Action, events: &mpsc::Sender<Event>) -> Result<Option<PathBuf>> {
    let (path, send) = match action {
        Action::Send(file) => (file, true),
        Action::Receive(folder) => (folder, false),
        Action::Open => return Ok(None),
    };
    let path = validate(&path, send)?;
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
        let name = path.file_name().and_then(OsStr::to_str).context("Invalid file name.")?;
        let sent = airdrop::send(&link.alias, link.address, &path, |peers| {
            drop(wake);
            confirm(peers, name)
        })?;
        Ok(sent.then_some(path))
    } else {
        airdrop::receive(&link.alias, link.address, &path,
            |peer, name| confirm(&[peer.to_owned()], name).is_some(), mark_download)
    }
}

fn perform(lang: Language, link: awdl::Link, action: Action) -> Result<()> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    let (send, destination) = match &action {
        Action::Send(_) => (true, None),
        Action::Receive(path) => (false, Some(path.clone())),
        Action::Open => return Ok(()),
    };
    let waiting = if send {
        t("Looking for nearby devices…", "Procurando dispositivos próximos…", "Yakındaki aygıtlar aranıyor…")
    } else {
        t("Waiting for a file for up to 60 seconds…", "Aguardando um arquivo por até 60 segundos…", "60 saniyeye kadar dosya bekleniyor…")
    };
    let (events, inbox) = mpsc::channel();
    std::thread::Builder::new().name("airdrop-transfer".into()).spawn(move || {
        let result = transfer(link, action, &events);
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

fn run(action: Action, lang: Language) -> Result<()> {
    let _instance = Instance::acquire()?;
    let links = awdl::links().map_err(|_| anyhow::anyhow!("Windows could not find a ready AWDL link."))?;
    let action = if action == Action::Open { open_ui(lang, links.first())? } else { action };
    if action == Action::Open { return Ok(()); }
    if links.is_empty() {
        open_ui(lang, None)?;
    } else if let Some(link) = choose_link(lang, links)? {
        perform(lang, link, action)?;
    }
    Ok(())
}

fn main() {
    let (result, lang) = match arguments(std::env::args_os().skip(1)) {
        Ok((action, lang)) => (run(action, lang), lang),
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
            (Action::Send(PathBuf::from(path)), Language::Portuguese));
    }

    #[test]
    fn rejects_relative_paths_and_multiple_actions() {
        for args in [vec!["--send", "notes.txt"], vec!["--send", r"C:\notes.txt", "--receive", r"C:\Inbox"]] {
            assert!(arguments(args.into_iter().map(OsString::from)).is_err());
        }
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
