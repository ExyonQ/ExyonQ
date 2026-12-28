# 109 — WAF nativo con ámbito de vhost/ruta y acciones terminales

**Estado:** implementación 0.9.4 (WAF-08(i)); complementa ADR-096/097/098/100/107/108.
No reabre WAF-04 (CRS completo/PL>1), que sigue en 0.9.5. Este ADR fija la
semántica antes de tocar el motor.

## 1. Ámbito de reglas nativas

Campos opcionales en `[[waf.ruleset.rule]]` (solo reglas nativas; no aplican a
`rules_file` CRS, que conserva su alcance global de ruleset):

```toml
hosts  = ["example.test"]     # vhost(s) exactos, comparación ASCII case-insensitive
routes = ["admin-api"]       # nombres de ruta existentes en [[route]]
```

- **Regla global:** `hosts` y `routes` vacíos → se evalúa en todas las rutas y
  vhosts, igual que antes. Es el default y conserva la compatibilidad de configs.
- **Regla de vhost / ruta:** si un campo está presente, todos sus valores deben
  ser no vacíos y únicos; `hosts` limita al host exacto (sin puerto; el mismo
  `host` que ve el WAF en `WafRequest.host`) y `routes` al **nombre** de ruta
  seleccionada. Si ambos están presentes, deben cumplirse ambos (AND).
- **Herencia:** una ruta sin configuración explícita hereda todas las reglas
  globales y las de su vhost; no hay opt-out implícito. Las reglas de otra ruta
  o de otro vhost no se evalúan sobre ella. Una ruta no puede declarar reglas
  propias todavía (el ámbito vive en la regla, no en `[[route]]`).
- **Fases:** `connection` no tiene host/path/ruta HTTP; una regla con
  `hosts`/`routes` no puede declararse en `connection` (error de config con el
  campo). En el resto, el ámbito se evalúa contra la ruta/host **efectivos en
  el punto del gate**: cabeceras iniciales usan la ruta que el `RouteIndex`
  resuelve para el path/host/puerto cliente; el dispatch usa la ruta que
  selecciona (incluido rematch por rewrite); la respuesta usa la ruta cliente
  del request (el gate de respuesta se ejecuta con el path original). Un
  `fallback_rewrite` que cambia de ruta toma la política de la ruta destino en
  los gates posteriores; los gates ya ejecutados no se repiten.
- **Combinación y precedencia:** se evalúan todos los rulesets aplicables en
  orden de declaración. `allow` exime solo a las reglas restantes de su propio
  ruleset (FIX-02), nunca a otro ruleset ni a builtins; un block ya visto antes
  de un allow no se perdona. Entre rulesets, la acción más fuerte gana; los
  builtins globales siguen aplicando. Las exclusiones WAF-10 no cambian: pueden
  suprimir reglas por id/ámbito independientemente del scope de la regla.
- **Acciones terminales y allow:** `redirect`, `status` y `444` se representan
  como acción de bloqueo con un override de respuesta. Si coinciden varias
  acciones terminales, la prioridad es `444` (cierre) > `redirect` > `status`
  > bloqueo ordinario 403; el `allow` de otro ruleset no anula un bloqueo ya
  emitido. En `monitor` o `enforce=false` no se emite ninguna respuesta terminal.
- **Fallback / sin ruta:** si no hay ruta que case, no se aplica ninguna regla
  con `routes`; las globales se evalúan donde el gate exista. Un reload con
  config inválida es fail-closed: `config validate`/prepare falla con un
  diagnóstico que incluye `waf.ruleset.rule` y el campo (`hosts`, `routes`,
  `status`, `location` o `action`); la generación activa anterior no se toca.
  Un reload válido construye un snapshot nuevo y reemplaza el anterior de forma
  atómica.

## 2. Acciones `redirect`, `status` y `444`

Campos adicionales en `[[waf.ruleset.rule]]`: `status` (u16) y `location`
(string). Cada acción tiene contrato exacto:

| `action` | `status` | `location` | Fases permitidas | Efecto |
|---|---|---|---|---|
| `redirect` | obligatorio, uno de `301,302,303,307,308` | obligatorio; `http://`/`https://` o path absoluto `/…` (no `//`), sin CTL/espacios/CRLF, ≤2048 bytes | `request_headers`, `request_body_chunk`, `request_body_complete`, `response_headers` | sustituye la respuesta por `status` + `Location`; cuerpo vacío; no llega al upstream en fases de request |
| `status` | obligatorio, `200..=599`, excluido `444` | prohibido | mismas fases | sustituye la respuesta por ese `status`; cuerpo vacío; no llega al upstream en request |
| `444` (`alias close`) | prohibido | prohibido | solo `request_headers`, `request_body_chunk`, `request_body_complete` | cierra la conexión/stream **sin escribir una respuesta HTTP**; nunca se envía un `HTTP/1.1 444` |
| `allow`/`log`/`block` | prohibido | prohibido | las ya admitidas | semántica existente |

- `redirect`/`status`/`444` se rechazan en `connection` (no hay respuesta HTTP
  ni ruta) y en `response_body_chunk` (las cabeceras ya están comprometidas).
  `444` se rechaza además en fases de respuesta. Cualquier combinación inválida
  falla en `config validate` con el nombre de la regla y del campo.
- **Request phases:** el gate se evalúa antes del dispatch; la decisión terminal
  escribe la respuesta (redirect/status) o cierra (444) y el upstream no se
  invoca. **Response headers:** el override sustituye la respuesta antes de
  enviarse; el upstream ya fue invocado, y no se evalúa de nuevo el request.
- **Re-login / logs:** el evento WAF conserva fase, `rule_id`, acción y el
  override (`redirect <status>`, `status <code>`, `close 444`); el access log
  sigue registrando el outcome correspondiente. La regla que aporta el override
  es la que aparece en `x-waf-rule` para `status`/`redirect`; en `444` no hay
  respuesta, pero el log WARN identifica regla/fase/cierre.
- **Protocolos:**
  - **HTTP/1.1 wire** (fast path y Hyper): `redirect`/`status` escriben la
    respuesta con cabeceras correctas y `Location`; `444` hace `shutdown` del
    socket sin escribir ni un byte.
  - **HTTP/2 (Hyper):** `redirect`/`status` responden en el stream con
    status/headers normales; `444` devuelve error al servicio para resetear el
    stream afectado (RST_STREAM), sin bloquear ni cerrar los demás streams.
  - **HTTP/3 (s2n):** `redirect`/`status` se materializan como respuesta del
    stream; `444` resetea únicamente el stream (`stop_stream`), con los demás
    streams indemnes.
  - Si un protocolo no puede ofrecer la garantía de cierre, la combinación se
    rechaza; no se simula con un `HTTP 444`. Las pruebas E2E fijan lo que
    observa el cliente y el estado de los streams vecinos.
- **Valores de la petición:** `location` es un literal de configuración; no se
  interpola ningún valor recibido del cliente. La validación rechaza CR/LF y
  controles (anti header injection). `content-length` de respuestas terminales
  es 0 para `redirect`/`status`; `444` no emite cabeceras.

## 3. Consecuencias y límites

- Las reglas globales existentes no cambian; WAF-04/CRS completo/PL>1 sigue
  fuera de 0.9.4 y no se declara paridad CRS completa.
- El perfil CRS declarado (`docs/waf/crs-subset-profile.md`) no cambia; las
  acciones `redirect:`/`status:` de CRS seguirán reportadas como no soportadas.
- Un `redirect/status/444` en una regla con `target` incompatible con sus fases
  se rechaza por las reglas ya existentes de fase/target.
- Cualquier ampliación a reglas nativas por ruta con estado por conexión,
  capturas o mutación de cabeceras queda fuera de este ADR.
