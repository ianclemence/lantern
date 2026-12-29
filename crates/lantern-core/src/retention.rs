

use crate::budget::{dir_size, Budget, FsStat};
use crate::config::Config;
use crate::error::Result;
use crate::logging;
use crate::storage::Db;
use crate::timeutil;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub artifacts_compressed: u64,
    pub artifacts_deleted: u64,
    pub traces_deleted: u64,
    pub bytes_reclaimed: u64,
    pub data_root_bytes: u64,
    pub data_cap_bytes: u64,
    pub fs_free_bytes: u64,
    pub fs_floor_bytes: u64,
    pub vacuum: String,
}

impl Report {
    pub fn summary(&self) -> String {
        format!(
            "data root {:.1}/{:.1} MB | fs free {:.1} GB (floor {:.1} GB) | reclaimed {:.1} MB | +{} compressed, -{} artifacts, -{} traces | vacuum: {}",
            self.data_root_bytes as f64 / 1_048_576.0,
            self.data_cap_bytes as f64 / 1_048_576.0,
            self.fs_free_bytes as f64 / 1e9,
            self.fs_floor_bytes as f64 / 1e9,
            self.bytes_reclaimed as f64 / 1_048_576.0,
            self.artifacts_compressed,
            self.artifacts_deleted,
            self.traces_deleted,
            self.vacuum
        )
    }
}

pub fn run(config: &Config, db: &Db, budget: &Budget) -> Result<Report> {
    let mut rep = Report::default();
    let now = timeutil::now();

    let expired = db.artifacts_expired(now)?;
    for a in expired {
        let path = Path::new(&a.path);
        if !a.compressed {
            if path.exists() && logging::compress_file(path) {
                let new_len = std::fs::metadata(logging::gz_path_of(path))
                    .map(|m| m.len())
                    .unwrap_or(a.bytes as u64);
                rep.bytes_reclaimed += (a.bytes as u64).saturating_sub(new_len);
                db.update_artifact(
                    a.id,
                    &logging::gz_path_of(path).display().to_string(),
                    new_len,
                    true,
                )?;
                rep.artifacts_compressed += 1;
                continue;
            }
        }
        
        if path.exists() {
            let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            if std::fs::remove_file(path).is_ok() {
                rep.bytes_reclaimed += len;
            }
        }
        db.delete_artifact(a.id)?;
        rep.artifacts_deleted += 1;
    }

    rep.traces_deleted = prune_dir(&config.paths.traces(), config.trace_retention_days);

    let logs = config.paths.logs();
    let before = dir_size(&logs);
    logging::enforce_log_cap(&logs, config.log_cap_bytes, config.log_retention_days);
    rep.bytes_reclaimed += before.saturating_sub(dir_size(&logs));

    let fs = FsStat::for_path(&config.paths.root)?;
    let free_pct = if fs.total_bytes > 0 {
        (fs.free_bytes * 100 / fs.total_bytes) as u8
    } else {
        100
    };
    if free_pct < config.vacuum_free_percent {
        
        let db_bytes = db.file_size();
        if fs.free_bytes > db_bytes + fs.floor_bytes(config.floor_percent) {
            db.full_vacuum()?;
            rep.vacuum = "full".into();
        } else {
            db.incremental_vacuum()?;
            rep.vacuum = "incremental (low free space)".into();
        }
    } else {
        db.incremental_vacuum()?;
        rep.vacuum = "incremental".into();
    }

    budget.resync(&config.paths.root);
    rep.data_root_bytes = budget.used_bytes();
    rep.data_cap_bytes = budget.cap_bytes();
    rep.fs_free_bytes = fs.free_bytes;
    rep.fs_floor_bytes = fs.floor_bytes(config.floor_percent);

    Ok(rep)
}

fn prune_dir(dir: &Path, days: u64) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let cutoff =
        std::time::SystemTime::now().checked_sub(std::time::Duration::from_secs(days * 86_400));
    let Some(cutoff) = cutoff else { return 0 };
    let mut n = 0;
    for e in rd.flatten() {
        let Ok(md) = e.metadata() else { continue };
        if !md.is_file() {
            continue;
        }
        if md.modified().map(|m| m < cutoff).unwrap_or(false) {
            if std::fs::remove_file(e.path()).is_ok() {
                n += 1;
            }
        }
    }
    n
}

pub fn startup_line(config: &Config, budget: &Budget) -> String {
    let fs = FsStat::for_path(&config.paths.root).unwrap_or(FsStat {
        total_bytes: 0,
        free_bytes: 0,
    });
    format!(
        "data root {:.1}/{:.1} MB ({}%) | fs free {:.1} GB of {:.1} GB | floor keeps {:.1} GB free",
        budget.used_bytes() as f64 / 1_048_576.0,
        budget.cap_bytes() as f64 / 1_048_576.0,
        if budget.cap_bytes() > 0 {
            budget.used_bytes() * 100 / budget.cap_bytes()
        } else {
            0
        },
        fs.free_bytes as f64 / 1e9,
        fs.total_bytes as f64 / 1e9,
        fs.floor_bytes(config.floor_percent) as f64 / 1e9,
    )
}

pub fn check_floor(config: &Config) -> Result<FsStat> {
    let fs = FsStat::for_path(&config.paths.root)?;
    check_floor_against(fs, config.floor_percent)?;
    Ok(fs)
}

fn check_floor_against(fs: FsStat, floor_percent: u8) -> Result<()> {
    let floor = fs.floor_bytes(floor_percent);
    if fs.free_bytes < floor {
        return Err(crate::CoreError::BudgetExceeded(format!(
            "filesystem has {:.2} GB free but the {:.1}% floor requires {:.2} GB — \
             free space before running `lantern setup`",
            fs.free_bytes as f64 / 1e9,
            floor_percent,
            floor as f64 / 1e9
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Paths};

    fn test_config() -> Config {
        let root = std::env::temp_dir().join(format!(
            "lantern-ret-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("t")
        ));
        let mut c = Config::load().unwrap();
        c.paths = Paths::new(root.clone());
        c.data_cap_bytes = 10 * 1024 * 1024;
        c
    }

    #[test]
    fn compress_then_delete_artifacts() {
        let config = test_config();
        let _ = std::fs::remove_dir_all(&config.paths.root);
        config.paths.ensure().unwrap();
        let db = Db::open(&config.paths.db()).unwrap();

        let art = config.paths.artifacts().join("scan1.txt");
        std::fs::write(&art, vec![b'A'; 200_000]).unwrap();
        db.add_artifact(Some("f"), "scan", &art.display().to_string(), 200_000, 1)
            .unwrap();

        let budget = Budget::new(config.data_cap_bytes, dir_size(&config.paths.root));
        let r = run(&config, &db, &budget).unwrap();
        assert_eq!(
            r.artifacts_compressed, 1,
            "expired artifact should gzip: {:?}",
            r
        );
        assert!(logging::gz_path_of(&art).exists());

        {
            let mut st = db.all_artifacts().unwrap();
            st.clear();
        }
        
        let r2 = run(&config, &db, &budget).unwrap();
        assert_eq!(
            r2.artifacts_deleted, 1,
            "compressed artifact should be removed: {r2:?}"
        );
        assert!(!logging::gz_path_of(&art).exists());

        assert!(r.data_root_bytes > 0);
        assert!(r.fs_free_bytes > 0);
        let _ = std::fs::remove_dir_all(&config.paths.root);
    }

    #[test]
    fn startup_line_mentions_budget() {
        let config = test_config();
        let budget = Budget::new(config.data_cap_bytes, 12345);
        let line = startup_line(&config, &budget);
        assert!(line.contains("data root"));
        assert!(line.contains("floor"));
    }

    #[test]
    fn floor_check_logic() {
        let comfortable = FsStat {
            total_bytes: 100_000_000_000,
            free_bytes: 50_000_000_000,
        };
        assert!(check_floor_against(comfortable, 20).is_ok());

        let under_floor = FsStat {
            total_bytes: 100_000_000_000,
            free_bytes: 10_000_000_000,
        };
        let err = check_floor_against(under_floor, 20).unwrap_err();
        assert!(err.to_string().contains("floor"), "{err}");

        let exact = FsStat {
            total_bytes: 100_000_000_000,
            free_bytes: 20_000_000_000,
        };
        assert!(check_floor_against(exact, 20).is_ok());
    }

    #[test]
    fn floor_check_runs_against_the_real_filesystem() {
        let config = test_config();
        let _ = check_floor(&config);
    }
}
