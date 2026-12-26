# Adminer PDO PostgreSQL database-name NUL truncation (GHSA-ppcf-545x-q33p)

Adminer through 6.3.3 accepts a NUL byte in the login page's `db` value. With
the PDO PostgreSQL driver selected (`?ext=pdo` and `pdo_pgsql` loaded),
`PdoDb::dsn()` passes the value to PDO, which truncates the DSN at the NUL and
loses the closing quote. `pdo_pgsql` then appends `user='...'` and
`password='...'`, so libpq reads the user name as connection options. An
unauthenticated visitor can name an attacker-controlled PostgreSQL server and
make libpq load a shared library through an `sslkey=...:engine` option, running
code as the web-server user. The fix in 6.3.4 refuses a NUL in `PdoDb::dsn()`
for every PDO driver.

## Detection

`agent/exploits/ghsa_ppcf_545x_q33p.py` attributes the Adminer login page from
its token input, `auth[driver]` select with a `pgsql` option and version
footer. It sends a synthetic login to the reserved non-resolving host
`ostorlab-invalid.invalid:65432` with a normal `db` value (the control) and the
same login with a NUL byte in `db`. The control must return a PostgreSQL
connection error, proving the PDO PostgreSQL path is reachable. The NUL login
must then return a libpq connection-info parse error that differs from the
control; the fixed server returns the ordinary `Invalid credentials.`
rejection. The check follows at most one same-origin redirect per login, uses a
64 KiB body cap and one 15-second deadline, and sends no credential, uploads no
library, runs no code and changes no state.

## Validation

Real Adminer 6.3.3 and 6.3.4 single-file releases served by PHP 8.4.23 with
`pdo_pgsql`, plus the loopback protocol mock in
`tests/exploits/ghsa_ppcf_545x_q33p_mock.py`:

| Case | Control (`db` without NUL) | NUL in `db` | Result |
| --- | --- | --- | --- |
| Adminer 6.3.3 | `SQLSTATE[08006] ... could not translate host name` | `SQLSTATE[08006] ... missing "=" after "u'" in connection info string` | **TP** |
| Adminer 6.3.4 | `SQLSTATE[08006] ... could not translate host name` | `Invalid credentials.` | **TN** |
| Generic Adminer page without login markers | n/a | n/a | **TN** |
| Control without the PDO connection error | `Invalid credentials.` | n/a | **TN** |
| NUL stripped by the server | `SQLSTATE[08006] ... could not translate host name` | same as control | **TN** |

Focused tests: `python -m pytest tests/exploits/ghsa_ppcf_545x_q33p_test.py`.
The companion fingerprint is the existing `Ostorlab/agent_whatweb` Adminer
plugin, whose version extraction is fixed in the same run.

## Limitation

A deployment whose `pdo_pgsql` extension is absent, or which selects the native
`pgsql` driver, does not reach the vulnerable PDO `dsn()` path and is not
reported. The check confirms the NUL truncation, the documented root cause of
the code-execution primitive; it does not upload the shared library or execute
code.
