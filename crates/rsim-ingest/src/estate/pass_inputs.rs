//! A snapshot consumes its inputs. Passes on a retained base borrow them.
//! Only a source edit takes a private copy of the affected device.

use super::Input;
use std::borrow::Cow;

pub(super) enum PassInputs<'a> {
    Snapshot(Vec<Input>),
    Shared(&'a [Input]),
    Edited(Vec<Cow<'a, Input>>),
    Preview(&'a [Cow<'a, Input>]),
}

impl From<Vec<Input>> for PassInputs<'_> {
    fn from(inputs: Vec<Input>) -> Self {
        Self::Snapshot(inputs)
    }
}

impl<'a> PassInputs<'a> {
    pub fn iter(&self) -> Box<dyn Iterator<Item = &Input> + '_> {
        match self {
            Self::Snapshot(items) => Box::new(items.iter()),
            Self::Shared(items) => Box::new(items.iter()),
            Self::Edited(items) => Box::new(items.iter().map(AsRef::as_ref)),
            Self::Preview(items) => Box::new(items.iter().map(AsRef::as_ref)),
        }
    }

    pub fn entries(self) -> Box<dyn Iterator<Item = Cow<'a, Input>> + 'a> {
        match self {
            Self::Snapshot(items) => Box::new(items.into_iter().map(Cow::Owned)),
            Self::Shared(items) => Box::new(items.iter().map(Cow::Borrowed)),
            Self::Edited(items) => Box::new(items.into_iter()),
            Self::Preview(items) => Box::new(items.iter().map(|item| Cow::Borrowed(item.as_ref()))),
        }
    }
}

#[cfg(feature = "routing-metrics")]
pub(super) fn record_borrowed(input: &Input) {
    let (config, section_bytes) = match input {
        Input::Vyos { config, .. } => (config, 0),
        Input::Nxos {
            config, sections, ..
        }
        | Input::Iosxe {
            config, sections, ..
        }
        | Input::Iosxr {
            config, sections, ..
        } => {
            let xr = matches!(input, Input::Iosxr { .. });
            let borrowed = sections
                .iter()
                .filter(|(name, _)| !xr || name.as_str() != "bundle_members")
                .map(|(_, (bytes, _))| bytes.len())
                .sum();
            (config, borrowed)
        }
        _ => return,
    };
    crate::routing_metrics::record(|work| {
        work.borrowed_devices += 1;
        work.borrowed_config_bytes += config.len();
        work.borrowed_section_bytes += section_bytes;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collected::Collected;

    #[test]
    fn previews_borrow_unchanged_devices_and_an_edit_is_private() {
        let original: Vec<_> = (0..16)
            .map(|i| Input::Vyos {
                name: format!("router{i}"),
                file: format!("router{i}/config"),
                config: vec![i; 64 * 1024],
                collected: Collected::default(),
            })
            .collect();
        let mut pass: Vec<_> = PassInputs::Shared(&original).entries().collect();
        assert_eq!(pass.len(), 16);
        assert!(
            pass.iter()
                .zip(&original)
                .all(|(item, input)| std::ptr::eq(item.as_ref(), input))
        );
        let Input::Vyos { config, .. } = pass[2].to_mut() else {
            unreachable!()
        };
        config[0] = 100;
        let preview = PassInputs::Preview(&pass);
        let preview: Vec<_> = preview.entries().collect();
        assert_eq!(preview.len(), 16);
        for (i, input) in preview.into_iter().enumerate() {
            assert!(matches!(input, Cow::Borrowed(_)));
            assert_eq!(std::ptr::eq(input.as_ref(), &original[i]), i != 2);
            let Input::Vyos { config, .. } = input.as_ref() else {
                unreachable!()
            };
            assert_eq!(config[0], if i == 2 { 100 } else { i as u8 });
        }
        let Input::Vyos { config, .. } = &original[2] else {
            unreachable!()
        };
        assert_eq!(config[0], 2);
        let edited: Vec<_> = PassInputs::Edited(pass).entries().collect();
        assert_eq!(edited.len(), 16);
        for (i, entry) in edited.iter().enumerate() {
            assert_eq!(matches!(entry, Cow::Owned(_)), i == 2);
            assert_eq!(std::ptr::eq(entry.as_ref(), &original[i]), i != 2);
            let Input::Vyos {
                name, file, config, ..
            } = entry.as_ref()
            else {
                unreachable!()
            };
            assert_eq!(name, &format!("router{i}"));
            assert_eq!(file, &format!("router{i}/config"));
            assert_eq!(config.len(), 64 * 1024);
            assert_eq!(config[0], if i == 2 { 100 } else { i as u8 });
            assert!(config[1..].iter().all(|&b| b == i as u8));
        }
    }
}
