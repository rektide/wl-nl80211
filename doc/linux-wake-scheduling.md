# Scheduling Linux wakeups with least privilege

## Bottom line

For this job system, treat waking the machine as scheduler infrastructure, not as a capability of an ephemeral job.

The best-fitting design is:

```mermaid
flowchart TD
    J["Ephemeral jobs"] -->|create future work| D["Durable job store"]
    D --> S["Scheduler computes earliest deadline"]
    S --> B["User D-Bus wake service, activated on demand"]
    B -->|create or replace WakeSystem timer| U["systemd --user manager"]
    U -->|CAP_WAKE_ALARM| K["Kernel alarmtimer"]
    K -->|resume machine| S
```

The jobs and scheduler need no Linux capability. The D-Bus service can also remain unprivileged if it delegates ownership of the actual wake timer to `systemd --user`. Only the long-lived user manager needs `CAP_WAKE_ALARM`.

This is an excellent match for D-Bus activation: the wake service can be started for a request, ask the user manager to retain a `WakeSystem=yes` timer, and exit. The service will be activated again for the next request.

There is one critical distinction:

- D-Bus or socket activation means the service need not be running **before a request arrives**.
- Activation does not preserve a timerfd after its owning process exits. If the wake service directly owns a `CLOCK_*_ALARM` timerfd, it must remain alive while that timer is armed.
- If the wake service creates a systemd timer instead, `systemd --user` owns the timer and the wake service may exit.

## The three separate responsibilities

Keep these independent:

1. **Job state:** “job B becomes runnable at 04:30.”
2. **Scheduling:** “the next future deadline is 04:30.”
3. **Machine wake:** “ensure Linux is awake by 04:30.”

The durable job store is the source of truth. The wake mechanism should be a small, replaceable projection of that state. It only needs to represent the next deadline, or possibly one systemd timer per pending job.

An ephemeral job may create any number of later jobs and disappear. After each committed schedule change, the scheduler recomputes the earliest deadline and updates the wake mechanism.

## The Linux permission involved

Linux gates wake-capable alarm clocks with the narrowly scoped capability:

```text
CAP_WAKE_ALARM
```

It authorizes timers based on:

```text
CLOCK_REALTIME_ALARM
CLOCK_BOOTTIME_ALARM
```

`CLOCK_REALTIME_ALARM` is appropriate for a calendar deadline such as “04:30 tomorrow.” `CLOCK_BOOTTIME_ALARM` is appropriate for elapsed-time scheduling and includes time spent suspended. Creating one of these timerfds without `CAP_WAKE_ALARM` fails with `EPERM`.

This capability is far narrower than root or `CAP_SYS_ADMIN`, but it still carries a power and availability risk. A holder can repeatedly wake the machine and drain a laptop battery.

## How a user unit receives the capability

Yes, a user unit can receive `CAP_WAKE_ALARM`. The capability flows in two stages:

```mermaid
flowchart LR
    P["PID 1 / pam_systemd"] -->|seed capability| M["user@UID.service"]
    M -->|explicit AmbientCapabilities opt-in| W["wakebroker.service"]
```

A user unit cannot manufacture a capability. Its `systemd --user` manager must already possess it in the required capability sets.

Since systemd 254, `pam_systemd` normally gives `CAP_WAKE_ALARM` to the `user@.service` manager and to regular local-seat sessions. The user manager deliberately does not pass that ambient capability to every service by default. A child service that directly creates alarm timers must explicitly request it.

Illustrative user service:

```ini
# ~/.config/systemd/user/wakebroker.service
[Unit]
Description=Per-user machine wake broker

[Service]
Type=dbus
BusName=io.example.WakeBroker1
ExecStart=%h/.local/libexec/wakebroker

AmbientCapabilities=CAP_WAKE_ALARM
CapabilityBoundingSet=CAP_WAKE_ALARM
NoNewPrivileges=yes
```

Here:

- `AmbientCapabilities=` asks the user manager to place the capability in the service process's ambient set. systemd also arranges the necessary inheritable set.
- `CapabilityBoundingSet=` limits this service to the one capability.
- `NoNewPrivileges=yes` prevents later privilege acquisition by the service or its children.

This works only if the user manager received the capability. A per-user unit can reduce or select from its manager's authority, but cannot exceed it.

### If systemd owns the wake timer

For the preferred delegated design, the D-Bus service itself does **not** need the capability lines above. It asks the user manager to create a transient timer equivalent to:

```bash
systemd-run --user \
  --unit=next-job-wake \
  --on-calendar='2026-09-20 04:30:00' \
  --timer-property=WakeSystem=yes \
  --timer-property=AccuracySec=1s \
  /usr/bin/systemctl --user start job-scheduler-reconcile.service
```

The user manager uses its own `CAP_WAKE_ALARM` to implement `WakeSystem=yes`. The caller and the service eventually started by the timer do not need that capability.

In production, the broker would normally call the user manager's D-Bus `StartTransientUnit` API rather than spawning `systemd-run`. The command above is simply a useful model and test.

### If the broker owns a timerfd

If the broker directly does something like:

```c
timerfd_create(CLOCK_REALTIME_ALARM, TFD_CLOEXEC);
```

then it needs `AmbientCapabilities=CAP_WAKE_ALARM` and must remain running while the alarm is armed. When the final file descriptor referring to a timerfd closes, the kernel disarms and frees the timer.

This version is useful if atomic, rapid rearming of one earliest-deadline timer matters more than allowing the broker to exit.

## D-Bus activation and socket activation

Both are good choices for a per-user broker.

| Property | User D-Bus activation | User socket activation |
| --- | --- | --- |
| Natural API | Typed methods, errors, signals, introspection | A custom byte protocol |
| Activation trigger | First call to the well-known bus name | First connection or traffic on the socket |
| Endpoint retained while service is down | Bus name activation metadata | Listening socket held by systemd |
| Caller identity | D-Bus credentials | `SO_PEERCRED` on an `AF_UNIX` socket |
| Per-user location | User bus | Usually `%t/wakebroker.sock` |
| Best fit here | `SetNextWake`, `ClearWake`, `GetWake` | A deliberately tiny local protocol |

For a D-Bus service managed by systemd, the service unit normally uses `Type=dbus` and `BusName=`. A D-Bus `.service` activation file maps that well-known name to the systemd unit. When no process owns the name, the next method call activates the unit.

A narrow interface is enough:

```text
SetNextWake(deadline, generation)
ClearWake(generation)
GetWake() -> deadline, generation
```

A generation or revision value helps reject stale scheduler updates.

## What “per-user” does and does not protect

A user bus is scoped to a UID, so another ordinary login user normally cannot call your D-Bus service. That makes a user service a good fit when machine wake is legitimately part of one user's session and job system.

It is not an isolation boundary between programs running as the same UID. Any process running as that user can generally talk to the user's bus and user manager. If that user manager has `CAP_WAKE_ALARM`, the user can also install another user unit with `AmbientCapabilities=CAP_WAKE_ALARM` or ask the manager to create a `WakeSystem=yes` timer directly.

Therefore:

| Policy goal | Appropriate design |
| --- | --- |
| This user's programs may wake the machine | Per-user manager and user D-Bus service |
| Only one component within the same UID may wake it | Same-UID user service is not a strong boundary; use a dedicated UID or system broker |
| Only selected users on a multiuser host may wake it | Selectively seed the capability, or use a system broker with caller policy |
| No login session should be required | Enable lingering for that user, or use a system service |

There is a subtle multiuser default to audit. On systemd 254 and newer, `pam_systemd` normally seeds `CAP_WAKE_ALARM` into every regular local user's manager. A user-scoped bus stops other users from calling **your** broker, but it does not necessarily stop them from arranging their own wakeups.

If that matters, do not rely on bus scoping alone. Options include:

1. Configure the system's PAM or systemd user-record policy so only selected user managers receive `CAP_WAKE_ALARM`.
2. For `systemd-homed` accounts, use the account's capability ambient and bounding-set fields.
3. Use a root-configured, instance-specific override for the selected `user@UID.service`, while disabling the broad PAM default for other sessions.
4. Prefer a machine-wide broker running as a dedicated unprivileged service account, with only `CAP_WAKE_ALARM`, when strict multiuser authorization matters.

The exact PAM files are distribution-specific. Any selective policy should be tested on login sessions as well as `user@.service`, since a local-seat session may receive the default capability independently of the user manager.

## User-manager lifetime

A user manager usually starts with the user's first session. Depending on system policy, it may stop after the user's last logout. If it stops, its transient timers disappear.

If wakes must survive logout, use one of these:

- Enable lingering for the selected account with a root-authorized `loginctl enable-linger USER`.
- Run the broker or timer in the system manager instead.

Lingering keeps the per-user manager available without an interactive login. It does not make transient units survive a reboot. After a user-manager restart or reboot, the scheduler should read its durable job store, recompute the earliest deadline, and recreate the wake timer.

## Recommended lifecycle

1. An ephemeral job commits newly created future jobs to the durable store.
2. The scheduler computes the earliest future runnable time.
3. It calls the per-user D-Bus broker.
4. The broker creates or replaces the user manager's `WakeSystem=yes` timer.
5. The broker exits if it has no other work.
6. The user manager retains the wake timer.
7. At expiry, the kernel resumes the machine and systemd starts a reconciliation service.
8. The scheduler claims all due jobs and installs the next wake.

The timer should wake a reconciler, not encode the whole job graph. The database remains authoritative.

### Avoiding lost-wakeup races

The unsafe sequence is:

```text
commit earlier job
machine suspends
publish earlier wake
```

Practical defenses:

- Persist the job before acknowledging successful scheduling.
- Update the wake immediately after the commit.
- When replacing a timer, install the new earlier timer before removing the old one when the unit design permits it.
- Reconcile periodically and whenever the broker, scheduler, or user manager starts.
- If this system controls suspend, perform a final `reconcile-next-wakeup` before allowing sleep.
- Treat the wake as permission to run due-job reconciliation, not as proof that exactly one named job is due.

## Checking whether the capability path works

First inspect the per-user manager:

```bash
mgr_pid=$(systemctl show "user@$(id -u).service" -p MainPID --value)
getpcaps "$mgr_pid"
grep '^Cap\(Inh\|Prm\|Eff\|Bnd\|Amb\):' "/proc/$mgr_pid/status"
```

To decode the ambient mask:

```bash
mgr_pid=$(systemctl show "user@$(id -u).service" -p MainPID --value)
capsh --decode="$(awk '/^CapAmb:/ { print $2 }' "/proc/$mgr_pid/status")"
```

To test whether the manager can pass the capability to a user service:

```bash
systemd-run --user --pipe --wait \
  --property=AmbientCapabilities=CAP_WAKE_ALARM \
  --property=CapabilityBoundingSet=CAP_WAKE_ALARM \
  /usr/bin/capsh --print
```

To test a user-manager-owned wake timer:

```bash
systemd-run --user \
  --unit=wake-test \
  --on-active=2m \
  --timer-property=WakeSystem=yes \
  --timer-property=AccuracySec=1s \
  /usr/bin/logger -t wake-test 'wake timer fired'

systemctl --user status wake-test.timer
systemctl --user show wake-test.timer -p WakeSystem -p NextElapseUSecRealtime
```

Then suspend the machine and verify both the resume and the journal entry. Hardware and firmware must support timed wake.

If the transient unit can be created but suspend does not wake, inspect the user manager's capabilities, the timer unit's `WakeSystem` property, kernel logs, and RTC wake support separately.

## Suspend, hibernation, logout, reboot, and poweroff

These are different durability boundaries:

| Event | User `WakeSystem=yes` timer |
| --- | --- |
| Suspend to RAM | Intended to wake the system, hardware permitting |
| Hibernation | May work, hardware and platform dependent |
| Broker exits after delegating timer | Fine; the user manager owns it |
| User manager exits | Timer is lost |
| Reboot | Transient timer is lost; rebuild it from durable state |
| Full shutdown / S5 | Do not assume it works; use direct RTC or firmware facilities if required |

Direct `/dev/rtc0`, `/sys/class/rtc/rtc0/wakealarm`, or `rtcwake` access is appropriate only when the running kernel cannot own the required lifetime, especially wake after full shutdown. Raw RTC alarms are harder to compose because hardware often exposes effectively one alarm, so independent writers can overwrite one another.

## Recommendation for this system

Start with a per-user, D-Bus-activated wake service that delegates a single next-deadline `WakeSystem=yes` timer to `systemd --user`.

- Keep the durable schedule in the existing scheduler database.
- Give no capabilities to ephemeral jobs.
- Give no capability to the D-Bus helper if it only creates systemd timers.
- Let the user manager hold `CAP_WAKE_ALARM` and the actual alarm.
- Enable lingering only if wakes must survive logout.
- Reconstruct the transient timer from the database on manager or scheduler startup.
- Move to a system broker only if you need authorization between users, authorization between untrusted processes sharing one UID, or operation with no user-manager lifetime.

If later you need tighter atomic rearming than transient timer replacement provides, keep the same D-Bus API but change the implementation to a long-running broker holding one `CLOCK_REALTIME_ALARM` timerfd. At that point, add `AmbientCapabilities=CAP_WAKE_ALARM` to that one user unit.

## References

- [Linux `timerfd_create(2)`](https://man7.org/linux/man-pages/man2/timerfd_create.2.html), including `CLOCK_REALTIME_ALARM`, `CLOCK_BOOTTIME_ALARM`, and timerfd lifetime
- [Linux `capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html), including `CAP_WAKE_ALARM` and ambient capability semantics
- [systemd `pam_systemd(8)`](https://www.freedesktop.org/software/systemd/man/pam_systemd.html), including the systemd 254 default capability behavior
- [systemd change that enabled user wake alarms](https://github.com/systemd/systemd/pull/26548), including the explicit requirement that individual user services opt in with `AmbientCapabilities=`
- [systemd timer units](https://www.freedesktop.org/software/systemd/man/systemd.timer.html), including `WakeSystem=` behavior
- [systemd execution environment](https://www.freedesktop.org/software/systemd/man/systemd.exec.html), including `AmbientCapabilities=`, `CapabilityBoundingSet=`, and `NoNewPrivileges=`
- [systemd service units](https://www.freedesktop.org/software/systemd/man/systemd.service.html), including `Type=dbus` and `BusName=`
