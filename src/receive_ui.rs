use std::cell::Cell;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};

use crate::airdrop;
use crate::awdl;
use crate::dialog::{self, Dialog, Wait};
use crate::profile::Profile;
use crate::receive_policy::{self, Decision, Policy};
use crate::{Language, mark_download, validate};

pub(crate) fn choose_destination(profile: &Profile) -> Option<PathBuf> {
    let mut picker = rfd::FileDialog::new();
    if let Some(folder) = &profile.destination { picker = picker.set_directory(folder); }
    picker.pick_folder()
}

pub(crate) fn preferences(lang: Language) -> Result<()> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    loop {
        let profile = Profile::load()?;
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
                    let destination = validate(&path, false)?;
                    Profile::update(|profile| {
                        profile.destination = Some(destination);
                        Ok(())
                    })?;
                }
            }
            Some((1, _)) => history(&Profile::load()?, lang)?,
            Some((2, _)) => trust(lang)?,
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

fn trust(lang: Language) -> Result<()> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    let identity = Profile::identity()?.fingerprint();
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
                        Profile::update(|profile| profile.enroll(fingerprint, label))?;
                    }
                }
            }
            Some((2, _)) => {
                let profile = Profile::load()?;
                let peers: Vec<_> = profile.peers().map(|(key, name)| (key.to_owned(), format!("{name}\n{key}"))).collect();
                let choices: Vec<_> = peers.iter().map(|(_, label)| label.clone()).collect();
                if choices.is_empty() {
                    dialog::ask(Dialog { heading, detail: t("No trusted devices.", "Nenhum dispositivo confiável.", "Güvenilen aygıt yok."), buttons: &[], choices: &[] })?;
                } else if let Some((_, Some(index))) = dialog::ask(Dialog { heading, detail: "",
                    buttons: &[t("Remove", "Remover", "Kaldır")], choices: &choices })? {
                    if let Some((key, _)) = peers.get(index) {
                        Profile::update(|profile| {
                            profile.revoke(key);
                            Ok(())
                        })?;
                    }
                }
            }
            _ => return Ok(()),
        }
    }
}

enum ReceiveEvent {
    Offer { peer: String, name: String, deadline: Instant, reply: mpsc::Sender<bool> },
    Finished(usize, Result<()>),
}

pub(crate) fn receive_session(lang: Language, link: awdl::Link, shell_owner: Option<u32>, policy: Policy) -> Result<()> {
    let t = |en, pt, tr| lang.text(en, pt, tr);
    let profile = Profile::load()?;
    let Some(folder) = choose_destination(&profile) else { return Ok(()) };
    let folder = validate(&folder, false)?;
    let (title, explanation) = match policy {
        Policy::Ask => (t("Stay visible and ask", "Ficar visível e pedir confirmação", "Görünür kal ve onay iste"), t(
            "Nearby devices can see this PC. You approve each transfer. Receiving ends when you choose Stop, Windows locks, the link drops, or the RustyFiles shell exits.",
            "Dispositivos próximos podem ver este PC. Você confirma cada transferência. O recebimento termina ao escolher Parar, quando o Windows é bloqueado, a conexão cai ou o shell do RustyFiles é fechado.",
            "Yakındaki aygıtlar bu bilgisayarı görebilir. Her aktarımı siz onaylarsınız. Durdur’u seçtiğinizde, Windows kilitlendiğinde, bağlantı kesildiğinde veya RustyFiles kabuğu kapandığında alma sona erer.",
        )),
        Policy::Trusted => (t("Always accept trusted devices", "Aceitar sempre de dispositivos confiáveis", "Güvenilen aygıtları otomatik kabul et"), t(
            "Verified trusted devices can send to this folder without a prompt. AirDrop asks before saving offers from other devices.",
            "Dispositivos confiáveis verificados podem enviar para esta pasta sem confirmação. O AirDrop pede confirmação para outros dispositivos.",
            "Doğrulanmış güvenilir aygıtlar bu klasöre onaysız gönderebilir. AirDrop diğer aygıtlar için onay ister.",
        )),
        Policy::Everyone => (t("Auto-accept Everyone for 10 minutes", "Aceitar de todos por 10 minutos", "Herkesi 10 dakika otomatik kabul et"), t(
            "Anyone nearby can send files to this folder without a prompt. Receiving stops after 10 minutes or when you choose Stop.",
            "Qualquer pessoa por perto poderá enviar arquivos a esta pasta sem confirmação. O recebimento termina em 10 minutos ou ao escolher Parar.",
            "Yakındaki herkes onay olmadan bu klasöre dosya gönderebilir. Alma 10 dakika sonra veya Durdur’u seçtiğinizde biter.",
        )),
    };
    let detail = format!("{explanation}\n\n{}", folder.display());
    let start = if policy == Policy::Ask { t("Start receiving", "Iniciar recebimento", "Almayı başlat") }
        else { t("Start auto-accept", "Iniciar recebimento automático", "Otomatik almayı başlat") };
    if dialog::ask(Dialog { heading: title, detail: &detail, buttons: &[start], choices: &[] })?.is_none() {
        return Ok(());
    }
    ensure!(receive_policy::windows_unlocked(), "Windows must be unlocked to start receiving AirDrop");
    ensure!(link.is_current(), "The AirDrop link changed. Reopen AirDrop.");
    let identity = Profile::identity()?;
    let timer = Arc::new(policy.window(Instant::now()));
    let status_file = crate::receive_status::StatusFile::publish(&crate::profile::directory()?, policy, timer.end())?;
    let worker_timer = Arc::clone(&timer);
    let (events, inbox) = mpsc::channel();
    let status = format!("{}\n{}", t("Saving received files to", "Salvando arquivos recebidos em", "Alınan dosyaların kaydedileceği klasör"), folder.display());
    std::thread::Builder::new().name("airdrop-receive".into()).spawn(move || {
        let mut count = 0usize;
        let received = (|| {
            let owner = shell_owner.map(crate::receive_status::Owner::open).transpose()?;
            let next_link_check = Cell::new(Instant::now());
            let keep_open = || {
                if status_file.stop_requested() || owner.as_ref().is_some_and(|owner| !owner.running()) {
                    return false;
                }
                let now = Instant::now();
                if now < next_link_check.get() { return true; }
                next_link_check.set(now + Duration::from_secs(1));
                link.is_current()
            };
            let active = || worker_timer.active(Instant::now(), receive_policy::windows_unlocked() && keep_open());
            let session = airdrop::Receiver { identity: &identity, window: &worker_timer, authenticate_senders: policy == Policy::Trusted,
                repeat: true, keep_open: &keep_open };
            airdrop::receive(&link.alias, link.address, &folder, session,
            |peer, name, fingerprint| {
                let current = active() && link.is_current();
                // An open receive session must pick up a revocation before its next offer.
                let trusted = current && policy == Policy::Trusted && fingerprint.is_some()
                    && Profile::load().is_ok_and(|profile| profile.trusted(fingerprint));
                match receive_policy::decide(policy, current, trusted) {
                    Decision::Accept => true,
                    Decision::Deny => false,
                    Decision::Ask => {
                        let (reply, answer) = mpsc::channel();
                        let deadline = Instant::now() + Duration::from_secs(60);
                        let offer = ReceiveEvent::Offer { peer: peer.to_owned(), name: name.to_owned(), deadline, reply };
                        if events.send(offer).is_err() { return false; }
                        while Instant::now() < deadline && active() {
                            match answer.recv_timeout(Duration::from_millis(100)) {
                                Ok(accepted) => return accepted && Instant::now() < deadline && active() && link.is_current(),
                                Err(mpsc::RecvTimeoutError::Disconnected) => return false,
                                Err(mpsc::RecvTimeoutError::Timeout) => {}
                            }
                        }
                        false
                    }
                }
            }, mark_download, |file| {
                count += 1;
                Profile::record_transfer(file, false, 1);
                Ok(())
            })
        })();
        drop(status_file);
        let _ = events.send(ReceiveEvent::Finished(count, received));
    })?;
    let waiting = (|| -> Result<_> {
        loop {
            match dialog::wait_receiving(title, &status, &inbox, timer.end(), t("Stop", "Parar", "Durdur"))? {
                Wait::Ready(ReceiveEvent::Offer { peer, name, deadline, reply }) => {
                    let heading = t("Accept this AirDrop offer?", "Aceitar esta oferta do AirDrop?", "AirDrop teklifi kabul edilsin mi?");
                    let label = t("Device names are unverified.", "Os nomes dos dispositivos não foram verificados.", "Aygıt adları doğrulanmadı.");
                    let detail = format!("{label}\n\n{peer}\n{name}\n\n{status}");
                    let cancelled = || timer.stopped();
                    let accepted = dialog::ask_while(Dialog { heading, detail: &detail,
                        buttons: &[t("Accept", "Aceitar", "Kabul et")], choices: &[] }, Some(deadline), Some(&cancelled))?.is_some();
                    let _ = reply.send(accepted);
                }
                event => return Ok(event),
            }
        }
    })();
    // Close admission even if creating the native dialog failed.
    timer.stop();
    let mut finished = waiting?;
    // An offer can be queued just as the dialog's Stop button is clicked.
    while matches!(finished, Wait::Cancelled | Wait::Ready(ReceiveEvent::Offer { .. })) {
        drop(finished);
        finished = dialog::wait(t("Stopping AirDrop", "Encerrando o AirDrop", "AirDrop durduruluyor"), "", &inbox, false)?;
    }
    let Wait::Ready(ReceiveEvent::Finished(count, received)) = finished else { bail!("The AirDrop worker stopped."); };
    let heading = t("AirDrop receiving ended", "Recebimento do AirDrop encerrado", "AirDrop alımı sona erdi");
    let detail = format!("{}  {count}", t("Transfers received", "Transferências recebidas", "Alınan aktarım sayısı"));
    if count != 0 || received.is_ok() {
        dialog::ask(Dialog { heading, detail: &detail, buttons: &[], choices: &[] })?;
    }
    received
}
