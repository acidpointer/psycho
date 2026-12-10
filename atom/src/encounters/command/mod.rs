//! ATOM's xNVSE console command and namespaced event share one request queue.
//! The callbacks never place an actor. The gameplay tick consumes the request.

pub(super) mod diagnostics;

use std::ffi::{CStr, c_char, c_void};
use std::sync::atomic::{AtomicU64, Ordering};

use libnvse::api::command::{Param, ParamType};
use libnvse::api::command_table::CommandTable;
use libnvse::api::event_manager::{EventFlags, EventManager, EventParamType};
use libnvse::plugin::PluginContext;
use libnvse::{ParamInfo, Script, ScriptEventList, TESObjectREFR, UInt32};

use super::{Band, Request, goal::Kind, native};

const EVENT: &str = "Atom:Command";
const COMMAND: &str = "atom";
// Provisional single slot above the published registry and below PsychoInfo.
const OPCODE: u32 = 0x64A7;
static PARAMETERS: [EventParamType; 1] = [EventParamType::String];
static REQUESTS: AtomicU64 = AtomicU64::new(0);
const ACTIONS: &[Request] = &[
    Request::Surprise,
    Request::Friendly,
    Request::Goal(Kind::Cross),
    Request::Goal(Kind::Patrol),
    Request::Goal(Kind::Guard),
    Request::Goal(Kind::Investigate),
    Request::Group(1),
    Request::Group(2),
    Request::Group(3),
    Request::Split(2),
    Request::Split(3),
    Request::Distance(Band::Medium),
    Request::Distance(Band::Far),
    Request::Distance(Band::VeryFar),
    Request::Withdraw,
    Request::Status,
    Request::Roster,
    Request::Spots,
];
const FIRST_LEVEL: u8 = ACTIONS.len() as u8 + 1;

const HELP: &[&CStr] = &[
    c"ATOM encounters | atom or atom help",
    c"atom surprise / friendly - random hostile encounter / local friendly patrol",
    c"atom cross / patrol / guard / investigate - request that goal (investigate needs a recent fight)",
    c"atom solo / pair / squad - one, two, or three hostiles at one site",
    c"atom split / split3 - two or three separate hostile approaches",
    c"atom medium / far / veryfar - 1500-3000 / 3000-4500 / 4500-6500 units",
    c"atom level <1-10> - one hostile at that exact level offset; elite cooldown applies",
    c"atom withdraw - send owned groups to their planned exits when combat permits",
    c"atom status / roster / spots - write pacing, local actors, or spot history to atom-latest.log",
    c"Close the console to run a request. The log records the result or why it deferred.",
];
/// Claim the provisional slot during xNVSE plugin load if still vacant.
pub(crate) fn register_console(context: &mut PluginContext) -> bool {
    let Ok(table) = context.command_table() else {
        return false;
    };
    let Some(core) = table.get_by_name("GetNVSEVersion") else {
        return false;
    };
    if table.get_by_opcode(core.opcode()).is_none()
        || table.get_by_name(COMMAND).is_some()
        || table.get_by_opcode(OPCODE).is_some_and(|slot| {
            slot.name() != Some("")
                || slot.short_name() != Some("")
                || slot.help_text() != Some("command used for padding")
        })
    {
        return false;
    }
    if context.set_opcode_base(OPCODE).is_err() {
        return false;
    }
    context
        .register_command(
            COMMAND,
            "",
            "Show ATOM encounter commands or queue a request",
            false,
            &[
                Param::optional(ParamType::String),
                Param::optional(ParamType::String),
            ],
            Some(execute),
        )
        .is_ok()
}

pub(super) fn report_console(table: &CommandTable) {
    let registered = table.get_by_name(COMMAND).is_some_and(|command| {
        command.opcode() == OPCODE
            && unsafe { (*command.as_raw()).execute }.is_some_and(|handler| {
                std::ptr::fn_addr_eq(
                    handler,
                    execute as unsafe extern "C" fn(_, _, _, _, _, _, _, _) -> _,
                )
            })
    });
    if registered {
        log::info!("[ENCOUNTERS] Console command atom registered at {OPCODE:#06X}");
    } else {
        log::warn!(
            "[ENCOUNTERS] atom command unavailable at {OPCODE:#06X}. Use the Atom:Command event"
        );
    }
}

unsafe extern "C" fn execute(
    _params: *mut ParamInfo,
    data: *mut c_void,
    _reference: *mut TESObjectREFR,
    _container: *mut TESObjectREFR,
    script: *mut Script,
    _events: *mut ScriptEventList,
    result: *mut f64,
    offset: *mut UInt32,
) -> bool {
    let (Some(script), Some(offset), Some(result)) = (
        unsafe { script.as_ref() },
        unsafe { offset.as_ref() },
        unsafe { result.as_mut() },
    ) else {
        return false;
    };
    *result = 0.0;
    let length = script.info.dataLength as usize;
    if data.is_null() || data != script.data.cast() || length > isize::MAX as usize {
        return true;
    }
    // The VM supplies Script's live compiled buffer and offset. The default
    // command parser encodes a literal as u16 argument count, u16 length,
    // then the bytes of each supplied string. Omitted arguments have no payload.
    let bytecode = unsafe { std::slice::from_raw_parts(script.data, length) };
    let arguments = bytecode.get(*offset as usize..).unwrap_or_default();
    *result = f64::from(match arguments {
        [0, 0, ..] => dispatch(&[], None, true),
        [count @ (1 | 2), 0, rest @ ..] => {
            let mut bytes = rest;
            if let Some(action) = literal(&mut bytes) {
                let value = if *count == 2 {
                    literal(&mut bytes)
                } else {
                    None
                };
                if *count == 1 || value.is_some() {
                    dispatch(action, value, true)
                } else {
                    usage_error(true)
                }
            } else {
                usage_error(true)
            }
        }
        _ => usage_error(true),
    });
    true
}

fn literal<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    let (value, rest) = rest.split_at_checked(usize::from(u16::from_le_bytes(*length)))?;
    *bytes = rest;
    Some(value)
}

pub(crate) fn register(events: &EventManager) {
    if let Err(error) = events.register_event(EVENT, &PARAMETERS, EventFlags::ALLOW_SCRIPT_DISPATCH)
    {
        log::warn!("[ENCOUNTERS] Manual console event unavailable: {error}");
    } else if let Err(error) = events.set_native_handler(EVENT, Some(handle)) {
        log::warn!("[ENCOUNTERS] Manual command unavailable: {error}");
    }
}

unsafe extern "C" fn handle(_reference: *mut TESObjectREFR, parameters: *mut c_void) {
    if parameters.is_null() {
        return;
    }
    // xNVSE validates the declared string argument and supplies a synchronous
    // array of argument pointers. The native handler does not retain it.
    let argument = unsafe { parameters.cast::<*const c_char>().read() };
    if !argument.is_null() {
        let Ok(line) = unsafe { CStr::from_ptr(argument) }.to_str() else {
            return;
        };
        let mut words = line.split_ascii_whitespace();
        let action = words.next().unwrap_or_default().as_bytes();
        let value = words.next().map(str::as_bytes);
        if words.next().is_some() {
            usage_error(false);
        } else {
            dispatch(action, value, false);
        }
    }
}

fn dispatch(action: &[u8], value: Option<&[u8]>, console: bool) -> bool {
    if value.is_none() && (action.is_empty() || action.eq_ignore_ascii_case(b"help")) {
        for line in HELP {
            output(line, console);
        }
        return true;
    }
    let status = value.is_none() && action.eq_ignore_ascii_case(b"status");
    if status {
        diagnostics::status();
        if console {
            let _ = native::console_print(c"ATOM sampling status written to atom-latest.log.");
        }
    }
    let index = if action.eq_ignore_ascii_case(b"level") {
        let level = match value {
            Some([digit @ b'1'..=b'9']) => digit - b'0',
            Some(b"10") => 10,
            _ => return usage_error(console),
        };
        FIRST_LEVEL + level - 1
    } else if value.is_none()
        && let Some(index) = ACTIONS
            .iter()
            .position(|request| action.eq_ignore_ascii_case(request.name().as_bytes()))
    {
        index as u8 + 1
    } else {
        return usage_error(console);
    };
    if !super::config::current().enabled() {
        if status {
            return true;
        }
        output(c"ATOM encounters are disabled in MCM.", console);
        return false;
    }
    if !enqueue(&REQUESTS, index) {
        output(c"ATOM command queue is full.", console);
        return false;
    }
    output(
        c"ATOM request queued. Close the console to run it.",
        console,
    );
    true
}

fn usage_error(console: bool) -> bool {
    output(c"Invalid ATOM command. Use atom help.", console);
    false
}

fn output(line: &CStr, console: bool) {
    if !console || !native::console_print(line) {
        log::info!("[ENCOUNTERS] {}", line.to_string_lossy());
    }
}

// One byte per command. Zero terminates the queue. Both callbacks can
// publish while the game thread consumes without holding a lock.
fn enqueue(queue: &AtomicU64, index: u8) -> bool {
    queue
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
            let occupied = u64::BITS - pending.leading_zeros();
            let shift = occupied.div_ceil(8) * 8;
            (shift < 64).then(|| pending | (u64::from(index) << shift))
        })
        .is_ok()
}

fn dequeue(queue: &AtomicU64) -> Option<u8> {
    let pending = queue
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
            (pending != 0).then_some(pending >> 8)
        })
        .ok()?;
    Some(pending as u8)
}

pub(super) fn clear_requests() {
    REQUESTS.store(0, Ordering::Release);
}

pub(super) fn take_request() -> Option<Request> {
    let index = dequeue(&REQUESTS)?;
    if index < FIRST_LEVEL {
        ACTIONS.get(usize::from(index.checked_sub(1)?)).copied()
    } else {
        Some(Request::Level(index - FIRST_LEVEL + 1))
    }
}

#[cfg(test)]
mod tests {
    use super::{AtomicU64, dequeue, enqueue};

    #[test]
    fn queued_commands_survive_a_full_console_batch_in_order() {
        let queue = AtomicU64::new(0);
        for command in 1..=8 {
            assert!(enqueue(&queue, command));
        }
        assert!(!enqueue(&queue, 9));
        assert_eq!(dequeue(&queue), Some(1));
        assert!(enqueue(&queue, 9));
        for command in 2..=9 {
            assert_eq!(dequeue(&queue), Some(command));
        }
        assert_eq!(dequeue(&queue), None);
    }
}
