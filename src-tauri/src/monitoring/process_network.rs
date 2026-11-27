use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const STALE_AFTER: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct Sample {
    captured_at: Instant,
    started_at_ms: u64,
    elapsed: f64,
    rates: HashMap<u32, (u64, u64)>,
}

#[derive(Debug)]
pub struct ProcessNetwork {
    child: Child,
    started: Instant,
    latest: Arc<Mutex<Option<Sample>>>,
}

impl ProcessNetwork {
    pub fn start() -> std::io::Result<Self> {
        let mut child = Command::new("/usr/bin/nettop")
            .args([
                "-P",
                "-d",
                "-L",
                "0",
                "-s",
                "1",
                "-n",
                "-x",
                "-J",
                "time,bytes_in,bytes_out",
            ])
            .env("NSUnbufferedIO", "YES")
            .env("LC_ALL", "C")
            // Leave the write end open. EOF makes nettop repeatedly poll stdin.
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdout = child.stdout.take().expect("piped nettop stdout");
        let latest = Arc::new(Mutex::new(None));
        let reader = Arc::clone(&latest);
        let monitor = Self {
            child,
            started: Instant::now(),
            latest,
        };
        thread::Builder::new()
            .name("nettop-reader".into())
            .spawn(move || read_samples(BufReader::new(stdout), reader))?;
        Ok(monitor)
    }

    pub fn is_stale(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
            || self.latest.lock().map_or(true, |sample| {
                sample
                    .as_ref()
                    .map_or(self.started, |sample| sample.captured_at)
                    .elapsed()
                    > STALE_AFTER
            })
    }

    pub fn apply(&self, processes: &mut [super::ProcessInfo]) {
        let Ok(latest) = self.latest.lock() else {
            return;
        };
        let Some(sample) = latest
            .as_ref()
            .filter(|sample| sample.captured_at.elapsed() <= STALE_AFTER)
        else {
            return;
        };
        for process in processes {
            if process.start_time == 0
                || process.start_time.saturating_mul(1000) > sample.started_at_ms
            {
                continue;
            }
            if let Some(&(received, sent)) = sample.rates.get(&process.pid) {
                process.network_receive_rate = Some(received);
                process.network_send_rate = Some(sent);
            }
        }
    }
}

impl Drop for ProcessNetwork {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_samples(reader: impl BufRead, latest: Arc<Mutex<Option<Sample>>>) {
    let mut previous = None;
    let mut current = None;
    for line in reader.lines().map_while(Result::ok) {
        if line.trim_end() == "time,,bytes_in,bytes_out," {
            let now = Instant::now();
            if let Some(sample) = current.take() {
                if let Ok(mut latest) = latest.lock() {
                    *latest = Some(sample);
                }
            }
            // The first header marks a cumulative baseline. Each later header
            // starts a delta batch, finalized when the next header arrives.
            if let Some((at, started_at_ms)) = previous {
                let elapsed = now.duration_since(at).as_secs_f64();
                if (0.5..=3.0).contains(&elapsed) {
                    current = Some(Sample {
                        captured_at: now,
                        started_at_ms,
                        elapsed,
                        rates: HashMap::new(),
                    });
                }
            }
            previous = Some((now, crate::sampling::now_ms()));
        } else if let (Some(sample), Some((pid, received, sent))) =
            (current.as_mut(), parse_row(&line))
        {
            sample.rates.insert(
                pid,
                (rate(received, sample.elapsed), rate(sent, sample.elapsed)),
            );
        }
    }
}

fn rate(bytes: u64, elapsed: f64) -> u64 {
    (bytes as f64 / elapsed).round() as u64
}

fn parse_row(line: &str) -> Option<(u32, u64, u64)> {
    let (time, data) = line.split_once(',')?;
    if time.is_empty() {
        return None;
    }
    let mut fields = data.trim_end().strip_suffix(',')?.rsplitn(3, ',');
    let sent = fields.next()?.parse().ok()?;
    let received = fields.next()?.parse().ok()?;
    let (_, pid) = fields.next()?.rsplit_once('.')?;
    Some((pid.parse().ok()?, received, sent))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pid_and_direction_even_when_name_contains_punctuation() {
        assert_eq!(
            parse_row("01:02:03.500,x,y.z.42,900,400,"),
            Some((42, 900, 400))
        );
        assert_eq!(parse_row("01:02:03.500,idle.42,0,0,"), Some((42, 0, 0)));
        assert_eq!(parse_row("time,,bytes_in,bytes_out,"), None);
        assert_eq!(parse_row("01:02:03.500,bad.pid,900,400,"), None);
        assert_eq!(parse_row("01:02:03.500,bad.42,900,-1,"), None);
        assert_eq!(rate(900, 1.5), 600);
    }
}
