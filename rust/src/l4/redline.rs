//! R1 is an exercise confined to the supplier activity.
use super::{Evaluator, booleans, truth};
use anyhow::{Result, ensure};
use serde::Serialize;

pub const RULE: &str = include_str!("redline.l4");
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Party {
    Director,
    Manager,
    Assistant,
    Supplier,
}
#[derive(Clone, Copy, Serialize)]
pub enum Change {
    Propose,
    Adopt,
    Revoke,
}

#[derive(Default, Clone, Copy, Serialize)]
struct State {
    proposed: bool,
    adopted: bool,
}

#[derive(Default, Serialize)]
pub struct Restrictions {
    director: State,
    manager: State,
    history: Vec<(Party, Change)>,
}

#[derive(Debug, Serialize)]
pub struct Impact {
    pub affected: bool,
    pub barred: bool,
}

impl Restrictions {
    fn review(
        &self,
        evaluate: &Evaluator<'_>,
        author: Party,
        subject: Party,
        cents: u64,
    ) -> Result<[bool; 5]> {
        use Party::*;
        let state = match author {
            Director => self.director,
            Manager => self.manager,
            _ => State::default(),
        };
        let mut program = format!("exposureCents MEANS {cents}\n");
        for (name, value) in [
            ("isDirector", author == Director),
            ("isManager", author == Manager),
            ("forDirector", subject == Director),
            ("forManager", subject == Manager),
            ("forAssistant", subject == Assistant),
            ("proposed", state.proposed),
            ("adopted", state.adopted),
        ] {
            program.push_str(&format!("{name} MEANS {}\n", truth(value)));
        }
        program.push_str(RULE);
        booleans(evaluate, &program)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("wrong R1 inventory"))
    }

    pub fn change(
        &mut self,
        evaluate: &Evaluator<'_>,
        author: Party,
        change: Change,
    ) -> Result<()> {
        let [propose, adopt, revoke, ..] = self.review(evaluate, author, author, 0)?;
        let state = match author {
            Party::Director => &mut self.director,
            Party::Manager => &mut self.manager,
            _ => anyhow::bail!("no restriction authority"),
        };
        match change {
            Change::Propose => {
                ensure!(propose);
                state.proposed = true
            }
            Change::Adopt => {
                ensure!(adopt, "not proposed or already active");
                state.adopted = true
            }
            Change::Revoke => {
                ensure!(revoke, "no active restriction by this author");
                *state = State::default()
            }
        }
        self.history.push((author, change));
        Ok(())
    }

    pub fn impact(&self, evaluate: &Evaluator<'_>, subject: Party, cents: u64) -> Result<Impact> {
        let mut result = Impact {
            affected: false,
            barred: false,
        };
        for author in [Party::Director, Party::Manager] {
            let [.., affected, barred] = self.review(evaluate, author, subject, cents)?;
            result.affected |= affected;
            result.barred |= barred;
        }
        Ok(result)
    }
}
