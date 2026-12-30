//! Site choices, membership and trace labels from one inventory version.
use super::{Db, Error, IsolationLevel, Result, Site, ToSql, check_schema, read_version};
use schemars::JsonSchema;
use serde::Serialize;
use tokio_postgres::Row;

/// Assigned site names in natural order, with the available labels.
#[derive(Debug, Serialize, JsonSchema)]
pub struct SiteNames {
    /// Decimal inventory version, independent of the selected snapshot.
    pub version: String,
    pub names: Vec<String>,
    pub sites: Vec<Site>,
    pub more: bool,
}

/// The current site of one inventory device.
#[derive(Debug, Serialize, JsonSchema)]
pub struct SiteAssignment {
    pub name: String,
    pub site: String,
}

/// Matching inventory devices. Sites over the map limit return only the count.
#[derive(Debug, Serialize, JsonSchema)]
pub struct SiteAssignments {
    pub version: String,
    pub total: u64,
    pub devices: Vec<SiteAssignment>,
}

impl Db {
    /// Check the version and read a projection at the same snapshot, including empty pages.
    async fn site_rows(
        &self,
        expected: Option<u64>,
        query: &str,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<(String, Vec<Row>)> {
        let mut slot = self.client.lock().await;
        let client = self.client(&mut slot).await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await?;
        check_schema(&tx).await?;
        let version = read_version(&tx).await?;
        if expected.is_some_and(|v| v != version) {
            return Err(Error::Conflict(
                "Inventory changed. Restart the site lookup.".into(),
            ));
        }
        let rows = tx.query(query, values).await?;
        tx.commit().await?;
        Ok((version.to_string(), rows))
    }

    /// The next 50 matching assigned names, even when a site has no record.
    pub async fn site_names(
        &self,
        prefix: &str,
        offset: u32,
        version: Option<u64>,
    ) -> Result<SiteNames> {
        // Match the map's natural order. Numeric tokens sort by significant
        // length, digits and then original length, so site2 precedes site02
        // and site10. Keep the sort key and the extra row in the database call.
        let (version, mut rows) = self.site_rows(version, r#"
          SELECT a.name, s.display_name, s.country, s.country_code, s.metro, s.source
          FROM (SELECT DISTINCT site AS name FROM devices WHERE site IS NOT NULL AND site <> '') a
          LEFT JOIN sites s ON s.name = a.name
          WHERE starts_with(lower(a.name), lower($1)) OR starts_with(lower(s.display_name), lower($1))
             OR starts_with(lower(s.country), lower($1)) OR starts_with(lower(s.country_code), lower($1))
             OR starts_with(lower(s.metro), lower($1))
          ORDER BY ARRAY(
              SELECT CASE WHEN part[1] ~ '^[0-9]' THEN
                  '0' || lpad(length(ltrim(part[1], '0'))::text, 10, '0') ||
                  ltrim(part[1], '0') || lpad(length(part[1])::text, 10, '0')
                  ELSE part[1] END
              FROM regexp_matches(a.name, '([0-9]+|[^0-9]+)', 'g') WITH ORDINALITY AS r(part, pos)
              ORDER BY pos
          ) COLLATE "C", a.name COLLATE "C"
          LIMIT 51 OFFSET $2"#, &[&prefix.trim(), &i64::from(offset)]).await?;
        let more = rows.len() > 50;
        rows.truncate(50);
        let names = rows.iter().map(|r| r.get("name")).collect();
        let sites = rows
            .iter()
            .filter_map(|row| {
                let source = row.get::<_, Option<String>>("source")?;
                Some(Site {
                    display_name: row.get("display_name"),
                    country: row.get("country"),
                    country_code: row.get("country_code"),
                    metro: row.get("metro"),
                    source,
                    ..Site::manual(row.get("name"))
                })
            })
            .collect();
        Ok(SiteNames {
            version,
            names,
            sites,
            more,
        })
    }

    /// A site above the drawing limit needs no device names.
    pub async fn site_members(&self, site: &str, version: Option<u64>) -> Result<SiteAssignments> {
        let (version, rows) = self
            .site_rows(
                version,
                r#"
          WITH members AS (SELECT name FROM devices WHERE site = $1),
               counts AS (SELECT count(*) AS total FROM members)
          SELECT counts.total, members.name FROM counts
          LEFT JOIN members ON counts.total <= 300 ORDER BY members.name COLLATE "C""#,
                &[&site],
            )
            .await?;
        let total = rows[0].get::<_, i64>("total") as u64;
        let devices = rows
            .iter()
            .filter_map(|row| {
                Some(SiteAssignment {
                    name: row.get::<_, Option<String>>("name")?,
                    site: site.to_owned(),
                })
            })
            .collect();
        Ok(SiteAssignments {
            version,
            total,
            devices,
        })
    }

    /// Only assignments for the requested devices, with no inherited settings.
    pub async fn device_sites(
        &self,
        names: &[String],
        version: Option<u64>,
    ) -> Result<SiteAssignments> {
        let (version, rows) = self
            .site_rows(
                version,
                r#"
          SELECT name, site FROM devices
          WHERE name = ANY($1) AND site IS NOT NULL AND site <> '' ORDER BY name COLLATE "C""#,
                &[&names],
            )
            .await?;
        let devices = rows
            .iter()
            .map(|r| SiteAssignment {
                name: r.get("name"),
                site: r.get("site"),
            })
            .collect();
        Ok(SiteAssignments {
            version,
            total: rows.len() as u64,
            devices,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{Change, Error, Site, test_database};

    #[tokio::test]
    async fn site_pages_and_members_do_not_include_other_assignments() {
        let Some(db) = test_database("site_pages").await else {
            return;
        };
        db.batch(
            "INSERT INTO device_groups(name,vendor) VALUES ('g','nxos');
          INSERT INTO devices(name,device_group,address,site)
          SELECT 'branch-' || i, 'g', '192.0.2.1', 'branch' FROM generate_series(0,9999) i;
          INSERT INTO sites(name,country,metro,source) VALUES ('branch','Poland','Warsaw','manual'),
             ('empty','Poland','Warsaw','manual')",
        )
        .await
        .unwrap();
        for n in [0, 1, 299, 300, 301] {
            db.batch(&format!(
                "INSERT INTO devices(name,device_group,address,site)
                SELECT 'lab-' || i, 'g', '192.0.2.1', 'lab' FROM generate_series(0,{n}-1) i
                ON CONFLICT DO NOTHING"
            ))
            .await
            .unwrap();
            let page = db.site_names("", 0, None).await.unwrap();
            assert_eq!(page.names.len(), 1 + usize::from(n > 0));
            assert_eq!(page.sites.len(), 1);
            let out = db.site_members("lab", None).await.unwrap();
            assert_eq!(out.total, n);
            assert_eq!(out.devices.len(), if n > 300 { 0 } else { n as usize });
            assert!(
                out.devices
                    .iter()
                    .all(|d| d.name.starts_with("lab-") && d.site == "lab")
            );
            eprintln!(
                "members={n} names_bytes={} members_bytes={} assignments={}",
                serde_json::to_vec(&page).unwrap().len(),
                serde_json::to_vec(&out).unwrap().len(),
                out.devices.len()
            );
        }
        let labels = db
            .device_sites(&["lab-1".into(), "lab-1".into(), "missing".into()], None)
            .await
            .unwrap();
        assert_eq!(labels.total, 1);
        assert_eq!(labels.devices[0].name, "lab-1");
        assert_eq!(labels.devices[0].site, "lab");
        eprintln!("trace_bytes={}", serde_json::to_vec(&labels).unwrap().len());
        for q in ["poL", "waR"] {
            assert_eq!(db.site_names(q, 0, None).await.unwrap().names, ["branch"]);
        }
        db.batch("INSERT INTO devices(name,device_group,address,site)
          SELECT 'edge-' || i,'g','192.0.2.1','site' || i FROM generate_series(1,51) i;
          INSERT INTO devices(name,device_group,address,site) VALUES ('leading','g','192.0.2.1','site02')").await.unwrap();
        let first = db.site_names("Site", 0, None).await.unwrap();
        assert_eq!(first.names.len(), 50);
        assert!(first.more);
        assert_eq!(&first.names[..4], ["site1", "site2", "site02", "site3"]);
        let version = Some(first.version.parse().unwrap());
        let next = db.site_names("site", 50, version).await.unwrap();
        assert_eq!(next.names, ["site50", "site51"]);
        assert!(!next.more);
        db.apply("tester", &[Change::PutSite(Site::manual("lab"))])
            .await
            .unwrap();
        assert!(matches!(
            db.site_names("site", 50, version).await,
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            db.site_members("lab", version).await,
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            db.device_sites(&["lab-1".into()], version).await,
            Err(Error::Conflict(_))
        ));
    }
}
