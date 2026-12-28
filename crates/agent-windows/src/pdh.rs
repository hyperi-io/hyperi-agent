// Project:   hyperi-agent
// File:      crates/agent-windows/src/pdh.rs
// Purpose:   Reads performance counters by their English names
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads performance counters by their English names, with the Performance Data Helper.
//!
//! Windows loads the DLL of each counter's product into the process that reads it, so only the
//! service metrics helper calls this.

#![allow(unsafe_code, reason = "the module is the FFI to pdh.dll")]

use std::marker::PhantomData;
use std::mem::size_of;
use std::ptr;

use agent_core::service_metrics::counters::CounterValue;
use windows_sys::Win32::System::Performance::{
    PDH_ACCESS_DENIED, PDH_CANNOT_READ_NAME_STRINGS, PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_NO_COUNTER,
    PDH_CSTATUS_NO_INSTANCE, PDH_CSTATUS_NO_OBJECT, PDH_CSTATUS_VALID_DATA, PDH_HCOUNTER,
    PDH_HQUERY, PDH_MORE_DATA, PDH_NO_DATA, PDH_RAW_COUNTER_ITEM_W, PdhAddEnglishCounterW,
    PdhCloseQuery, PdhCollectQueryData, PdhGetRawCounterArrayW, PdhOpenQueryW,
};
use windows_sys::core::PWSTR;

const DENIED: &str = "Windows gives this account no performance counters: the agent's account has to be in the Performance Monitor Users group";

/// The most bytes one counter's instances may take, as its product says how many there are.
const MOST_ROOM: usize = 8 << 20;

/// Whether `code` says this host doesn't have the counter, or has no instance of it now.
const fn is_absent(code: u32) -> bool {
    matches!(
        code,
        PDH_CSTATUS_NO_COUNTER | PDH_CSTATUS_NO_INSTANCE | PDH_CSTATUS_NO_OBJECT | PDH_NO_DATA
    )
}

/// Whether Windows gives this account no counters. One outside the group can't read their names.
const fn is_denied(code: u32) -> bool {
    matches!(code, PDH_ACCESS_DENIED | PDH_CANNOT_READ_NAME_STRINGS)
}

/// Why `call` gave no counters.
fn reason(call: &str, code: u32) -> String {
    if is_denied(code) {
        DENIED.to_owned()
    } else {
        format!("{call} failed with {code:#010x}")
    }
}

/// A query and its counters, closed when it goes.
struct Query(PDH_HQUERY);

impl Drop for Query {
    fn drop(&mut self) {
        // SAFETY: the handle came from PdhOpenQueryW, and nothing uses it after this.
        unsafe {
            PdhCloseQuery(self.0);
        }
    }
}

impl Query {
    fn open() -> Result<Self, u32> {
        let mut query: PDH_HQUERY = ptr::null_mut();
        // SAFETY: a null source is this host now, and query is a local the call fills.
        let status = unsafe { PdhOpenQueryW(ptr::null(), 0, &raw mut query) };
        done(status).map(|()| Self(query))
    }

    fn add(&self, path: &str) -> Result<Counter<'_>, u32> {
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let mut counter: PDH_HCOUNTER = ptr::null_mut();
        // SAFETY: the query is open, wide is NUL-terminated, and counter is a local the call
        // fills.
        let status = unsafe { PdhAddEnglishCounterW(self.0, wide.as_ptr(), 0, &raw mut counter) };
        done(status).map(|()| Counter(counter, PhantomData))
    }

    /// Reads every counter added, once.
    fn collect(&self) -> Result<(), u32> {
        // SAFETY: the query is open.
        done(unsafe { PdhCollectQueryData(self.0) })
    }
}

/// A counter of an open query's, which closing the query ends.
#[derive(Debug, PartialEq)]
struct Counter<'a>(PDH_HCOUNTER, PhantomData<&'a Query>);

impl Counter<'_> {
    /// The value of each instance, or why it can't be read. Empty when it has none.
    fn values(&self) -> Result<Vec<CounterValue>, String> {
        // Words of 8 bytes, which an item is aligned to.
        let mut room: Vec<u64> = Vec::new();
        // Once for the size, and again when instances came in between.
        for _ in 0..4 {
            let (mut bytes, mut count) = (u32::try_from(room.len() * 8).unwrap_or(0), 0);
            let into = if room.is_empty() {
                ptr::null_mut()
            } else {
                room.as_mut_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>()
            };
            // SAFETY: the counter's query is open, and into is null or has room for bytes.
            match unsafe { PdhGetRawCounterArrayW(self.0, &raw mut bytes, &raw mut count, into) } {
                0 if !room.is_empty() => {
                    let fit = room.len() * 8 / size_of::<PDH_RAW_COUNTER_ITEM_W>();
                    let count = usize::try_from(count).unwrap_or(0).min(fit);
                    // SAFETY: the call filled count items at the start of room, whose names
                    // point into the rest of it.
                    let items = unsafe { std::slice::from_raw_parts(room.as_ptr().cast(), count) };
                    return Ok(items.iter().filter_map(value).collect());
                }
                PDH_MORE_DATA => {
                    let words = usize::try_from(bytes).unwrap_or(0).div_ceil(8);
                    // Twice the last room too, as the size isn't told again once some was given.
                    let words = (words + 32).max(room.len() * 2);
                    if words * 8 > MOST_ROOM {
                        return Err(format!("its instances take over {MOST_ROOM} bytes"));
                    }
                    room = vec![0; words];
                }
                code if code == 0 || is_absent(code) => return Ok(Vec::new()),
                code => return Err(reason("PdhGetRawCounterArray", code)),
            }
        }
        Err("its instances change as they are read".to_owned())
    }
}

fn value(item: &PDH_RAW_COUNTER_ITEM_W) -> Option<CounterValue> {
    let raw = &item.RawValue;
    matches!(raw.CStatus, PDH_CSTATUS_VALID_DATA | PDH_CSTATUS_NEW_DATA).then(|| CounterValue {
        instance: text(item.szName),
        value: raw.FirstValue,
        base: raw.SecondValue,
    })
}

const fn done(status: u32) -> Result<(), u32> {
    if status == 0 { Ok(()) } else { Err(status) }
}

/// The name at `name`, empty for a counter with no instances.
fn text(name: PWSTR) -> String {
    if name.is_null() {
        return String::new();
    }
    let mut long = 0;
    // SAFETY: PDH gives a NUL-terminated name, in room the caller still holds.
    unsafe {
        while *name.add(long) != 0 {
            long += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(name, long))
    }
}

/// The values of each counter at `paths`, in that order, and why the first of those that failed
/// did. One this host doesn't have gives none.
///
/// # Errors
///
/// Windows gives this account none, or can't read any.
pub fn counters(paths: &[String]) -> Result<(Vec<Vec<CounterValue>>, Option<String>), String> {
    let query = Query::open().map_err(|code| reason("PdhOpenQuery", code))?;
    let added: Vec<_> = paths.iter().map(|one| query.add(one)).collect();
    let failed = || added.iter().filter_map(|one| one.as_ref().err().copied());
    let denied = failed().find(|&code| is_denied(code));
    let first = denied.or_else(|| failed().find(|&code| !is_absent(code)));
    let mut lacks = first.map(|code| reason("PdhAddEnglishCounter", code));
    if !added.iter().any(Result::is_ok) {
        return lacks.map_or_else(|| Ok((vec![Vec::new(); paths.len()], None)), Err);
    }
    (query.collect()).map_err(|code| reason("PdhCollectQueryData", code))?;
    let mut values = Vec::with_capacity(paths.len());
    for (counter, path) in added.iter().zip(paths) {
        let read = counter
            .as_ref()
            .map_or_else(|_| Ok(Vec::new()), Counter::values);
        values.push(read.unwrap_or_else(|why| {
            lacks.get_or_insert_with(|| format!("{path}: {why}"));
            Vec::new()
        }));
    }
    Ok((values, lacks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_outside_the_group_is_told_of_it() {
        for code in [PDH_ACCESS_DENIED, PDH_CANNOT_READ_NAME_STRINGS] {
            assert_eq!(reason("PdhAddEnglishCounter", code), DENIED);
        }
        let other = reason("PdhCollectQueryData", PDH_CSTATUS_NO_OBJECT);
        assert_eq!(other, "PdhCollectQueryData failed with 0xc0000bb8");
    }

    /// Counters every Windows has, read from this host.
    #[test]
    fn this_hosts_counters_read_in_the_order_asked() {
        let paths = [
            r"\Memory\Available Bytes",
            r"\No Such Object(*)\At All",
            r"\LogicalDisk(*)\% Free Space",
            r"\Process(_Total)\Thread Count",
            r"\Memory\No Such Counter",
        ];
        let got = counters(&paths.map(str::to_owned));
        let (got, lacks) = got.unwrap();
        assert_eq!(lacks, None, "one this host lacks is no failure");
        let [memory, none, disks, total, missing] = &got[..] else {
            panic!("not one answer a path")
        };
        let [memory] = &memory[..] else {
            panic!("{memory:?}")
        };
        assert!(memory.value > 0, "{memory:?}");
        assert!(
            none.is_empty() && missing.is_empty(),
            "{none:?} {missing:?}"
        );
        let system = disks.iter().find(|disk| disk.instance == "C:");
        assert!(
            system.is_some_and(|disk| disk.value > 0 && disk.value < disk.base),
            "{disks:?}"
        );
        let [total] = &total[..] else {
            panic!("{total:?}")
        };
        assert_eq!(total.instance, "_Total");
        assert!(total.value > 100, "{total:?}");
    }

    #[test]
    fn a_host_with_none_of_them_gives_an_empty_answer_for_each() {
        let path = r"\No Such Object(*)\At All".to_owned();
        let got = counters(&[path.clone(), path]).unwrap();
        assert_eq!(got, (vec![Vec::new(), Vec::new()], None));
    }
}
