//! Attribute ordinary menu actions while their native endpoints are live.
//!
//! A saved offer bounds credit. A menu action that cannot prove the transfer
//! retires attribution for the touched form, without opening a new offer.

use crate::loot::native_memory::{at_word, read, word};
use crate::loot::session::with_native_opportunity;
use crate::loot::{SourceKey, is_protected_item};

use super::super::fixed::MenuStock;
use super::super::inventory::{
    FormAddress, delta_or_empty, existing_data, registered_form, uses_native_removal,
};
use super::super::item::{FORM_AMMO, ordinary_ammo};
use super::outcomes::Outcome;
use super::{AMMO_ACTIONS, PLAYER, PLAYER_LIST, View, ammo_id, reference_backed};
use std::sync::atomic::Ordering;

#[derive(Clone, Copy)]
pub(super) struct Action {
    view: View,
    source: SourceKey,
    form: FormAddress,
    id: u32,
    row: [u8; 12],
    requested: u32,
    deposit: bool,
}

pub(super) enum Before {
    Deposit(Stock),
    Take {
        stock: Stock,
        player: Player,
        remaining: u32,
    },
}

pub(super) struct Stock {
    data: usize,
    delta: i32,
}

pub(super) struct Player {
    address: usize,
    id: u32,
    stock: Stock,
}

impl Action {
    /// Identify one action in a source generation that can still earn credit.
    pub(super) fn identify(view: View, row: usize, requested: u32, take_all: bool) -> Option<Self> {
        if requested == 0 {
            return None;
        }
        let deposit = !take_all && word(view.menu, 0xF8)? as usize == view.menu + PLAYER_LIST;
        if !take_all && !deposit && !view.source_selected() {
            return None;
        }
        let row = read::<12>(row, 0)?;
        let form = FormAddress(at_word(&row, 8)?);
        if read::<1>(form.0 as usize, 4)?[0] != FORM_AMMO {
            return None;
        }
        AMMO_ACTIONS.fetch_add(1, Ordering::Relaxed);
        let id = ammo_id(form)?;
        let Some((source, can_credit)) = with_native_opportunity(|campaign| {
            let key = view.key(campaign)?;
            Some((key, campaign.menus.can_credit(key, id)))
        })
        .flatten() else {
            Outcome::NoCampaign.record(view.owner, None, Some(id));
            return None;
        };
        if !can_credit {
            Outcome::NoOffer.record(view.owner, Some(source), Some(id));
            return None;
        }
        Some(Self {
            view,
            source,
            form,
            id,
            row,
            requested,
            deposit,
        })
    }

    /// Read the source for a deposit, and both endpoints for a possible take.
    pub(super) fn capture(self) -> Result<Before, Outcome> {
        let data = self.view.data().ok_or(Outcome::NoInventory)?;
        if self.deposit {
            let delta = delta_or_empty(data, self.form).ok_or(Outcome::NoInventory)?;
            return Ok(Before::Deposit(Stock { data, delta }));
        }
        if !uses_native_removal(self.view.owner) {
            return Err(Outcome::UnmatchedTransfer);
        }
        if reference_backed(&self.row).ok_or(Outcome::IncompleteView)? {
            return Err(Outcome::ReferenceBacked);
        }
        if is_protected_item(self.id) {
            return Err(Outcome::Protected);
        }
        ordinary_ammo(self.form.0 as usize).ok_or(Outcome::UnsupportedStock)?;
        let (remaining, delta) = MenuStock::read(data)
            .ok_or(Outcome::UnsupportedStock)?
            .ammo(data, self.form)
            .ok_or(Outcome::AmbiguousStock)?;
        if remaining == 0 || at_word(&self.row, 4) != Some(remaining) {
            return Err(Outcome::AmbiguousStock);
        }
        Ok(Before::Take {
            stock: Stock { data, delta },
            player: Player::capture(self.form).ok_or(Outcome::NoInventory)?,
            remaining,
        })
    }

    /// Drop attribution for this form when the action cannot be isolated.
    pub(super) fn invalidate(self, reason: Outcome) {
        with_native_opportunity(|campaign| campaign.menus.invalidate(self.source, self.id));
        self.note(reason);
    }

    fn note(self, reason: Outcome) {
        let owner = if registered_form(self.view.id) == self.view.owner {
            self.view.owner
        } else {
            0
        };
        reason.record(owner, Some(self.source), Some(self.id));
    }

    /// Confirm net debit and credit after Fallout has handled the original action.
    pub(super) fn finish(self, before: Result<Before, Outcome>, nested: bool) -> u32 {
        if nested
            || ammo_id(self.form) != Some(self.id)
            || View::read(self.view.menu) != Some(self.view)
        {
            self.invalidate(Outcome::ScopeChanged);
            return 0;
        }
        match before {
            Ok(Before::Deposit(stock)) => {
                if self.stock_delta(&stock) != Some(stock.delta) {
                    self.invalidate(Outcome::Deposit);
                } else {
                    self.note(Outcome::ZeroTransfer);
                }
                0
            }
            Ok(Before::Take {
                stock,
                player,
                remaining,
            }) => {
                let Some(units) = self.confirmed_units(&stock, &player, remaining) else {
                    self.invalidate(Outcome::UnmatchedTransfer);
                    return 0;
                };
                let credited = with_native_opportunity(|campaign| {
                    campaign.menus.transfer(
                        self.source,
                        self.id,
                        remaining,
                        remaining - units,
                        units,
                    )
                })
                .unwrap_or(0);
                if units == 0 {
                    self.note(Outcome::ZeroTransfer);
                } else if credited == 0 {
                    self.note(Outcome::UnmatchedTransfer);
                }
                credited
            }
            Err(reason) => {
                self.invalidate(reason);
                0
            }
        }
    }

    fn stock_delta(self, stock: &Stock) -> Option<i32> {
        (self.view.data()? == stock.data)
            .then(|| delta_or_empty(stock.data, self.form))
            .flatten()
    }

    fn confirmed_units(self, stock: &Stock, player: &Player, remaining: u32) -> Option<u32> {
        let debit = stock.delta.checked_sub(self.stock_delta(stock)?)?;
        let credit = player.credit(self.form)?;
        let units = u32::try_from(debit).ok()?;
        (debit == credit && units <= self.requested && units <= remaining).then_some(units)
    }
}

impl Player {
    fn capture(form: FormAddress) -> Option<Self> {
        let address = word(PLAYER, 0)? as usize;
        let id = word(address, 0x0C)?;
        if id == 0 || registered_form(id) != address {
            return None;
        }
        // SAFETY: This is the current registered player on the gameplay thread.
        let data = unsafe { existing_data(address) }?;
        let delta = delta_or_empty(data, form)?;
        Some(Self {
            address,
            id,
            stock: Stock { data, delta },
        })
    }

    fn credit(&self, form: FormAddress) -> Option<i32> {
        if word(PLAYER, 0)? as usize != self.address || registered_form(self.id) != self.address {
            return None;
        }
        // SAFETY: The player singleton and its registration still agree.
        if unsafe { existing_data(self.address) }? != self.stock.data {
            return None;
        }
        delta_or_empty(self.stock.data, form)?.checked_sub(self.stock.delta)
    }
}
