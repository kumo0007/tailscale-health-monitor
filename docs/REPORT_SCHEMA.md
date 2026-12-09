# Report JSON schema (v1 planning stub)

`POST /v1/reports` — allowlisted fields only; **reject any unrecognized key**.

```json
{
  "schema_version": 1,
  "device_id": "<hex32>",
  "report_id": "<uuid-v4>",
  "created_at": "<UTC ISO-8601 Z>",
  "hostname": "<string>",
  "os": {
    "name": "Windows",
    "version": "<string>",
    "build": "<string>",
    "arch": "<string>"
  },
  "uptime_seconds": 0,
  "cpu": { "percent": 0.0 },
  "memory": { "total_bytes": 0, "used_bytes": 0 },
  "disks": [
    { "mount": "C:\\", "total_bytes": 0, "used_bytes": 0 }
  ]
}
```

Max body 16 KiB. No `processes` or command-related fields.
