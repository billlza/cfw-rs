# Logs

- Core log stream
- Helper/platform diagnostic stream
- Filtering and search
- Export/copy behavior

The app keeps separate local journals for startup, network errors, network
warnings and updates. After a write fails, flushing the journals reports that
topic until its next successful write. Repairing the file alone leaves the
error visible. The startup recovery panel reports the result of saving its
own event.

Recovery records show cumulative counts for this process. `not_queued` counts
entries that never reached the worker. `unwritten` counts queued entries that
failed before publication. `uncertain` counts entries published before a
directory flush failed. Those entries may already be present, so the worker
does not append them again. The counts exclude internal notices and normal
rotation of older records.

