use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Instant;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Controls::*;
use windows::Win32::UI::WindowsAndMessaging::{GetDlgItem, SW_HIDE, SendMessageW, ShowWindow};
use windows::core::{HRESULT, PCWSTR, w};

const DISMISS: i32 = 2;
const FIRST: i32 = 100;

pub struct Dialog<'a> {
    pub heading: &'a str,
    pub detail: &'a str,
    pub buttons: &'a [&'a str],
    pub choices: &'a [String],
}

pub enum Wait<T> {
    Ready(T),
    Cancelled,
    Disconnected,
}

struct Callback<'a, T> {
    waiting: Option<&'a Receiver<T>>,
    result: Option<Wait<T>>,
    cancellable: bool,
    has_choices: bool,
    deadline: Option<Instant>,
    cancelled: Option<&'a dyn Fn() -> bool>,
    countdown: Option<(Instant, u64, &'a str)>,
    stop: Option<&'a str>,
}

unsafe extern "system" fn callback<T>(
    hwnd: HWND, event: TASKDIALOG_NOTIFICATIONS, wparam: WPARAM, _: LPARAM, data: isize,
) -> HRESULT {
    // TaskDialogIndirect is synchronous and calls this on the dialog thread.
    let state = unsafe { &mut *(data as *mut Callback<'_, T>) };
    let send = |message: TASKDIALOG_MESSAGES, wparam: usize, lparam: isize| unsafe {
        SendMessageW(hwnd, message.0 as u32, Some(WPARAM(wparam)), Some(LPARAM(lparam)));
    };
    match event {
        TDN_CREATED => {
            if state.waiting.is_some() {
                send(TDM_SET_PROGRESS_BAR_MARQUEE, 1, 50);
                if !state.cancellable {
                    if let Ok(button) = unsafe { GetDlgItem(Some(hwnd), DISMISS) } {
                        let _ = unsafe { ShowWindow(button, SW_HIDE) };
                    }
                }
            }
            if state.has_choices {
                send(TDM_ENABLE_BUTTON, FIRST as usize, 0);
            }
        }
        TDN_RADIO_BUTTON_CLICKED => send(TDM_ENABLE_BUTTON, FIRST as usize, 1),
        TDN_TIMER => {
            if state.deadline.is_some_and(|deadline| Instant::now() >= deadline)
                || state.cancelled.is_some_and(|cancelled| cancelled()) {
                send(TDM_CLICK_BUTTON, DISMISS as usize, 0);
                return HRESULT(0);
            }
            if let Some(receiver) = state.waiting {
                let result = match receiver.try_recv() {
                    Ok(value) => Some(Wait::Ready(value)),
                    Err(TryRecvError::Disconnected) => Some(Wait::Disconnected),
                    Err(TryRecvError::Empty) => None,
                };
                if let Some(result) = result {
                    state.result = Some(result);
                    send(TDM_CLICK_BUTTON, DISMISS as usize, 0);
                    return HRESULT(0);
                }
            }
            if let Some((end, seconds, label)) = &mut state.countdown {
                let remaining = end.saturating_duration_since(Instant::now()).as_secs();
                if *seconds != remaining {
                    *seconds = remaining;
                    let text = wide(&format!("{label}\n{:02}:{:02}", remaining / 60, remaining % 60));
                    send(TDM_SET_ELEMENT_TEXT, TDE_CONTENT.0 as usize, text.as_ptr() as isize);
                }
            }
        }
        TDN_BUTTON_CLICKED if wparam.0 == DISMISS as usize && !state.cancellable && state.result.is_none() => {
            return HRESULT(1);
        }
        _ => {}
    }
    HRESULT(0)
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().map(|c| if c == 0 { 0xfffd } else { c }).chain([0]).collect()
}

fn show<T>(dialog: Dialog<'_>, state: &mut Callback<'_, T>) -> windows::core::Result<(i32, i32)> {
    let heading = wide(dialog.heading);
    let detail = wide(dialog.detail);
    let button_text: Vec<_> = dialog.buttons.iter().map(|s| wide(s)).collect();
    let radio_text: Vec<_> = dialog.choices.iter().map(|s| wide(s)).collect();
    let make_buttons = |labels: &[Vec<u16>], start| labels.iter().enumerate().map(|(i, s)| TASKDIALOG_BUTTON {
        nButtonID: start + i as i32,
        pszButtonText: PCWSTR(s.as_ptr()),
    }).collect::<Vec<_>>();
    let mut buttons = make_buttons(&button_text, FIRST);
    let stop_text = state.stop.map(wide);
    if state.waiting.is_some() && !state.cancellable {
        // The hidden button lets the timer dismiss the dialog once the worker finishes.
        buttons.push(TASKDIALOG_BUTTON { nButtonID: DISMISS, pszButtonText: w!("OK") });
    }
    if let Some(text) = &stop_text {
        buttons.push(TASKDIALOG_BUTTON { nButtonID: DISMISS, pszButtonText: PCWSTR(text.as_ptr()) });
    }
    let radio = make_buttons(&radio_text, FIRST);
    let mut flags = TDF_SIZE_TO_CONTENT;
    if state.cancellable { flags |= TDF_ALLOW_DIALOG_CANCELLATION; }
    if state.has_choices { flags |= TDF_NO_DEFAULT_RADIO_BUTTON; }
    if state.waiting.is_some() || state.deadline.is_some() || state.cancelled.is_some() { flags |= TDF_CALLBACK_TIMER; }
    if state.waiting.is_some() { flags |= TDF_SHOW_MARQUEE_PROGRESS_BAR; }

    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: flags,
        dwCommonButtons: if state.cancellable && state.stop.is_none() { TDCBF_CANCEL_BUTTON } else { TASKDIALOG_COMMON_BUTTON_FLAGS(0) },
        pszWindowTitle: w!("AirDrop"),
        pszMainInstruction: PCWSTR(heading.as_ptr()),
        pszContent: PCWSTR(detail.as_ptr()),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: if state.cancellable { DISMISS } else { FIRST },
        cRadioButtons: radio.len() as u32,
        pRadioButtons: radio.as_ptr(),
        pfCallback: Some(callback::<T>),
        lpCallbackData: std::ptr::from_mut(state) as isize,
        ..Default::default()
    };
    let (mut clicked, mut selected) = (0, 0);
    unsafe { TaskDialogIndirect(&config, Some(&mut clicked), Some(&mut selected), None)?; }
    Ok((clicked, selected))
}

pub fn ask(dialog: Dialog<'_>) -> windows::core::Result<Option<(usize, Option<usize>)>> {
    ask_until(dialog, None)
}

pub fn ask_until(dialog: Dialog<'_>, deadline: Option<Instant>) -> windows::core::Result<Option<(usize, Option<usize>)>> {
    ask_while(dialog, deadline, None)
}

pub(crate) fn ask_while(
    dialog: Dialog<'_>, deadline: Option<Instant>, cancelled: Option<&dyn Fn() -> bool>,
) -> windows::core::Result<Option<(usize, Option<usize>)>> {
    let mut state = Callback::<()> { waiting: None, result: None, cancellable: true, has_choices: !dialog.choices.is_empty(),
        deadline, cancelled, countdown: None, stop: None };
    let (button, radio) = show(dialog, &mut state)?;
    Ok((button >= FIRST).then(|| ((button - FIRST) as usize, (radio >= FIRST).then(|| (radio - FIRST) as usize))))
}

pub fn wait<T>(heading: &str, detail: &str, receiver: &Receiver<T>, cancellable: bool) -> windows::core::Result<Wait<T>> {
    let mut state = Callback { waiting: Some(receiver), result: None, cancellable, has_choices: false,
        deadline: None, cancelled: None, countdown: None, stop: None };
    show(Dialog { heading, detail, buttons: &[], choices: &[] }, &mut state)?;
    Ok(state.result.unwrap_or(Wait::Cancelled))
}

pub(crate) fn wait_receiving<T>(
    heading: &str, detail: &str, receiver: &Receiver<T>, end: Option<Instant>, stop: &str,
) -> windows::core::Result<Wait<T>> {
    let mut state = Callback { waiting: Some(receiver), result: None, cancellable: true, has_choices: false,
        deadline: None, cancelled: None, countdown: end.map(|end| (end, u64::MAX, detail)), stop: Some(stop) };
    show(Dialog { heading, detail, buttons: &[], choices: &[] }, &mut state)?;
    Ok(state.result.unwrap_or(Wait::Cancelled))
}
