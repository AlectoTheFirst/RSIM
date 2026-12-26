use super::*;

impl From<Error> for parts::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Authority => Self::Authority,
            Error::Capacity => Self::Capacity,
            Error::Limit => Self::Oversize,
            Error::Integrity => Self::Integrity,
            Error::Conflict | Error::Storage => Self::Storage,
        }
    }
}

impl From<parts::Error> for Error {
    fn from(error: parts::Error) -> Self {
        match error {
            parts::Error::Authority => Self::Authority,
            parts::Error::Capacity => Self::Capacity,
            parts::Error::Oversize => Self::Limit,
            parts::Error::Integrity => Self::Integrity,
            parts::Error::Worker | parts::Error::Storage => Self::Storage,
        }
    }
}

pub struct TableSource<'a, A> {
    store: &'a Store,
    graph: &'a StagedGraph,
    access: &'a A,
}

pub struct TableStage<'a, A> {
    store: &'a Store,
    access: &'a A,
    generation: Digest,
}

impl Store {
    pub fn table_source<'a, A: Access>(
        &'a self,
        graph: &'a StagedGraph,
        access: &'a A,
    ) -> TableSource<'a, A> {
        TableSource {
            store: self,
            graph,
            access,
        }
    }

    pub fn table_stage<'a, A: Access>(
        &'a self,
        access: &'a A,
        generation: Digest,
    ) -> TableStage<'a, A> {
        TableStage {
            store: self,
            access,
            generation,
        }
    }
}

impl<A: Access> parts::Source for TableSource<'_, A> {
    fn check(&self) -> parts::Result<()> {
        self.access.check()?;
        if self.graph.identity != self.store.identity {
            return Err(parts::Error::Integrity);
        }
        Ok(())
    }

    fn generation(&self, id: Digest) -> parts::Result<Generation<'_>> {
        self.check()?;
        if !self.graph.generations.contains(&id) {
            return Err(parts::Error::Authority);
        }
        let generation = self.access.generation(Scope::Generation, id)?;
        self.check()?;
        Ok(generation)
    }

    fn read(
        &self,
        r: &Reference,
        payload: &mut [u8],
        wrap: &mut [u8; WRAP_LENGTH],
    ) -> parts::Result<()> {
        self.check()?;
        r.require(Purpose::TablePart)?;
        self.graph.contains(self.store, r)?;
        self.store.files(self.access, r, payload, wrap)?;
        self.check()
    }
}

impl<A: Access> parts::Stage for TableStage<'_, A> {
    fn check(&self) -> parts::Result<()> {
        Ok(self.access.check()?)
    }

    fn generation(&self) -> parts::Result<Generation<'_>> {
        self.check()?;
        let generation = self.access.generation(Scope::Generation, self.generation)?;
        self.check()?;
        Ok(generation)
    }

    fn stage(&mut self, sealed: &Sealed) -> parts::Result<()> {
        self.check()?;
        sealed.reference.require(Purpose::TablePart)?;
        if sealed.reference.generation_id(&sealed.wrap)? != self.generation {
            return Err(parts::Error::Authority);
        }
        self.store.put(sealed)?;
        self.check()
    }
}
