use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};

use crate::airdrop;
use crate::awdl;
use crate::dialog::{self, Dialog, Wait};
use crate::profile::Profile;
use crate::receive_policy::{self, Decision, EVERYONE_WINDOW, Policy, Window};
use crate::{Language, mark_download, validate};

pub(crate) fn choose_destination(profile: &Profile) -> Option<PathBuf> {
    let mut picker = rfd::FileDialog::new();
    if let Some(folder) = &profile.destination { picker = picker.set_directory(folder); }
    picker.pick_folder()
}

pub(crate) fn preferences(lang: Language) -> Result<()> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    let mut profile = Profile::load()?;
    loop {
        let detail = match &profile.destination {
            Some(path) => path.display().to_string(),
            None => t("Choose where to receive files.", "Escolha onde receber os arquivos.", "Dosyaların alınacağı klasörü seçin.").to_owned(),
        };
        let actions = [
            t("Choose receive folder…", "Escolher pasta de recebimento…", "Alma klasörünü seç…"),
            t("Transfer history…", "Histórico de transferências…", "Aktarım geçmişi…"),
            t("Trusted devices…", "Dispositivos confiáveis…", "Güvenilen aygıtlar…"),
        ];
        match dialog::ask(Dialog { heading: "AirDrop", detail: &detail, buttons: &actions, choices: &[] })? {
            Some((0, _)) => {
                if let Some(path) = choose_destination(&profile) {
                    profile.destination = Some(validate(&path, false)?);
                    profile.save()?;
                }
            }
            Some((1, _)) => history(&profile, lang)?,
            Some((2, _)) => trust(&mut profile, lang)?,
            _ => return Ok(()),
        }
    }
}

fn history(profile: &Profile, lang: Language) -> Result<()> {
    let choices: Vec<_> = profile.history.iter().map(|entry| {
        let direction = if entry.outgoing { lang.text("Sent", "Enviado", "Gönderildi") }
            else { lang.text("Received", "Recebido", "Alındı") };
        let count = if entry.items > 1 { format!(" (+{})", entry.items - 1) } else { String::new() };
        format!("{direction} · {}{count}", entry.path.display())
    }).collect();
    let title = lang.text("Transfer history", "Histórico de transferências", "Aktarım geçmişi");
    let button = lang.text("Open containing folder", "Abrir pasta do arquivo", "Dosyanın bulunduğu klasörü aç");
    let buttons = [button];
    let detail = if choices.is_empty() { lang.text("No transfers yet.", "Nenhuma transferência.", "Henüz aktarım yok.") } else { "" };
    if let Some((_, Some(index))) = dialog::ask(Dialog { heading: title, detail,
        buttons: if choices.is_empty() { &[] } else { &buttons }, choices: &choices })? {
        if let Some(folder) = profile.history.get(index).and_then(|entry| entry.path.parent()) {
            let folder = validate(folder, false)?;
            let explorer = PathBuf::from(std::env::var_os("SystemRoot").context("Windows folder unavailable")?).join("explorer.exe");
            std::process::Command::new(explorer).arg(folder).spawn()?;
        }
    }
    Ok(())
}

fn trust(profile: &mut Profile, lang: Language) -> Result<()> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    let identity = profile.identity()?.fingerprint();
    let heading = t("Trusted devices", "Dispositivos confiáveis", "Güvenilen aygıtlar");
    let detail = format!("{}\n\n{identity}", t("This computer’s public fingerprint", "Impressão digital pública deste computador", "Bu bilgisayarın açık parmak izi"));
    let buttons = [
        t("Export this fingerprint…", "Exportar esta impressão digital…", "Bu parmak izini dışa aktar…"),
        t("Trust a fingerprint…", "Confiar em uma impressão digital…", "Bir parmak izine güven…"),
        t("Remove a trusted device…", "Remover dispositivo confiável…", "Güvenilen aygıtı kaldır…"),
    ];
    loop {
        match dialog::ask(Dialog { heading, detail: &detail, buttons: &buttons, choices: &[] })? {
            Some((0, _)) => {
                if let Some(path) = rfd::FileDialog::new().set_file_name("RustyFiles-AirDrop.txt").save_file() {
                    use std::io::Write;
                    let mut file = std::fs::OpenOptions::new().create_new(true).write(true).open(path)?;
                    writeln!(file, "{identity}")?;
                }
            }
            Some((1, _)) => {
                if let Some(path) = rfd::FileDialog::new().add_filter("Text", &["txt"]).pick_file() {
                    let path = validate(&path, true)?;
                    let mut fingerprint = String::new();
                    std::fs::File::open(&path)?.take(129).read_to_string(&mut fingerprint)?;
                    ensure!(fingerprint.len() <= 128, "Invalid fingerprint file");
                    let fingerprint = fingerprint.trim();
                    let label = path.file_stem().and_then(|s| s.to_str()).context("Invalid device label")?.to_owned();
                    let details = format!("{}\n\n{label}\n{fingerprint}", t(
                        "Compare this fingerprint with the one shown on the other device before trusting it.",
                        "Compare esta impressão digital com a do outro dispositivo antes de confiar nele.",
                        "Güvenmeden önce bu parmak izini diğer aygıtta gösterilen değerle karşılaştırın.",
                    ));
                    if dialog::ask(Dialog { heading, detail: &details,
                        buttons: &[t("Trust this fingerprint", "Confiar nesta impressão digital", "Bu parmak izine güven")], choices: &[] })?.is_some() {
                        profile.enroll(fingerprint, label)?;
                        profile.save()?;
                    }
                }
            }
            Some((2, _)) => {
                let peers: Vec<_> = profile.peers().map(|(key, name)| (key.to_owned(), format!("{name}\n{key}"))).collect();
                let choices: Vec<_> = peers.iter().map(|(_, label)| label.clone()).collect();
                if choices.is_empty() {
                    dialog::ask(Dialog { heading, detail: t("No trusted devices.", "Nenhum dispositivo confiável.", "Güvenilen aygıt yok."), buttons: &[], choices: &[] })?;
                } else if let Some((_, Some(index))) = dialog::ask(Dialog { heading, detail: "",
                    buttons: &[t("Remove", "Remover", "Kaldır")], choices: &choices })? {
                    if let Some((key, _)) = peers.get(index) {
                        profile.revoke(key);
                        profile.save()?;
                    }
                }
            }
            _ => return Ok(()),
        }
    }
}

pub(crate) fn automatic_receive(lang: Language, link: awdl::Link, shell_owner: Option<u32>) -> Result<()> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    let mut profile = Profile::load()?;
    let Some(folder) = choose_destination(&profile) else { return Ok(()) };
    let folder = validate(&folder, false)?;
    let detail = format!("{}\n\n{}", t(
        "Anyone nearby can send files to this folder without a prompt. Receiving stops after 10 minutes or when you choose Stop.",
        "Qualquer pessoa por perto poderá enviar arquivos a esta pasta sem confirmação. O recebimento termina em 10 minutos ou ao escolher Parar.",
        "Yakındaki herkes onay olmadan bu klasöre dosya gönderebilir. Alma 10 dakika sonra veya Durdur’u seçtiğinizde biter.",
    ), folder.display());
    let title = t("Auto-accept Everyone for 10 minutes", "Aceitar de todos por 10 minutos", "Herkesi 10 dakika otomatik kabul et");
    if dialog::ask(Dialog { heading: title, detail: &detail, buttons: &[t("Start auto-accept", "Iniciar recebimento automático", "Otomatik almayı başlat")], choices: &[] })?.is_none() {
        return Ok(());
    }
    ensure!(receive_policy::windows_unlocked(), "Windows must be unlocked to start AirDrop auto-accept");
    let identity = profile.identity()?;
    let timer = Arc::new(Window::new(Instant::now(), EVERYONE_WINDOW));
    let status_file = crate::receive_status::StatusFile::publish(&crate::profile::directory()?, timer.end())?;
    let worker_timer = Arc::clone(&timer);
    let (done, result) = mpsc::channel();
    let status = format!("{}\n{}", t("Saving received files to", "Salvando arquivos recebidos em", "Alınan dosyaların kaydedileceği klasör"), folder.display());
    std::thread::Builder::new().name("airdrop-auto-receive".into()).spawn(move || {
        let mut count = 0usize;
        let received = (|| {
            let owner = shell_owner.map(crate::receive_status::Owner::open).transpose()?;
            let keep_open = || !status_file.stop_requested() && owner.as_ref().is_none_or(|owner| owner.running());
            let session = airdrop::Receiver { identity: &identity, window: &worker_timer, authenticate_senders: false,
                repeat: true, keep_open: &keep_open };
            airdrop::receive(&link.alias, link.address, &folder, session,
            |_, _, _| {
                let current = worker_timer.active(Instant::now(), receive_policy::windows_unlocked()) && link.is_current();
                receive_policy::decide(Policy::Everyone, current, false) == Decision::Accept
            }, mark_download, |file| {
                count += 1;
                profile.remember(file);
                if let Err(error) = profile.save() { log::warn!("Could not record AirDrop history: {error}"); }
                Ok(())
            })
        })();
        drop(status_file);
        let _ = done.send((count, received));
    })?;
    let waiting = dialog::wait_countdown(title, &status, &result, timer.end(), t("Stop", "Parar", "Durdur"));
    // Close admission even if creating the native dialog failed.
    timer.stop();
    let finished = match waiting? {
        Wait::Cancelled => dialog::wait(t("Stopping AirDrop", "Encerrando o AirDrop", "AirDrop durduruluyor"), "", &result, false)?,
        finished => finished,
    };
    let Wait::Ready((count, received)) = finished else { bail!("The AirDrop worker stopped."); };
    let heading = t("Auto-accept ended", "Recebimento automático encerrado", "Otomatik alma sona erdi");
    let detail = format!("{}  {count}", t("Files received", "Arquivos recebidos", "Alınan dosya sayısı"));
    if count != 0 || received.is_ok() {
        dialog::ask(Dialog { heading, detail: &detail, buttons: &[], choices: &[] })?;
    }
    received
}
