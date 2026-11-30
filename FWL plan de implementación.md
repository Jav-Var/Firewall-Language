# FWL: plan de implementación del compilador de reglas de firewall

Proyecto de compiladores · Documento para lectura y para entregar a un agente de desarrollo · 28 de noviembre de 2026

## 1. Resumen del proyecto

**FWL** (*Firewall Language*) es un lenguaje pequeño y legible para describir políticas de filtrado de paquetes IPv4. El compilador `fwl` lee un archivo `.fwl`, lo valida, lo analiza y genera un archivo de reglas de **nftables** listo para cargarse en Linux con `nft -f`.

El proyecto recorre todas las etapas de un compilador:

1. **Análisis léxico y sintáctico** con Lark.
2. **Análisis semántico**: resolución de nombres, tipos, rangos y mensajes de error con línea y columna.
3. **Representación intermedia (IR)** neutral, con conjuntos de enteros representados como intervalos.
4. **Normalización** de las condiciones booleanas.
5. **Análisis estático** con Z3: reglas sombreadas, reglas imposibles y solapamientos con conflicto.
6. **Generación de código** nftables en texto.
7. **Validación** del resultado con `nft -c` (comprueba sintaxis sin aplicar nada).

### Alcance

| Nivel | Contenido |
| --- | --- |
| **Entregable mínimo (obligatorio)** | Etapas 1 a 4, 6 y 7 con la CLI. Es un compilador completo de principio a fin. |
| **Entregable recomendado** | Más el análisis con Z3 (etapa 5). Es la parte que más valor aporta. |
| **Extensión opcional** | Un segundo backend, BPF clásico, que reutiliza el mismo IR (sección 13). |

El proyecto se presenta como *generador de reglas de filtrado/firewall*. El backend BPF no es necesario para considerarlo completo.

### Fuera de alcance (versión 1)

IPv6, NAT, interfaces de red (`iif`/`oif`), tablas de otras familias, mapas y *sets* con nombre de nftables, carga automática de reglas en el sistema y reglas dinámicas.

## 2. Stack y dependencias

| Necesidad | Herramienta |
| --- | --- |
| Lenguaje | Python 3.11 o superior |
| Parser | `lark` (gramática LALR) |
| AST e IR | `dataclasses` inmutables (`frozen=True`) |
| Análisis | `z3-solver` más un módulo propio de intervalos (`ipaddress` solo para validar y formatear) |
| Backend | Generación de texto nftables |
| Validación | `nft -c -f archivo.nft` dentro de un *namespace* de red (`unshare -rn`) |
| CLI y errores | `typer` y `rich` |
| Pruebas | `pytest` y `hypothesis` |
| Calidad | `ruff` y `mypy --strict` |
| Solo para la extensión BPF o pruebas de extremo a extremo | `scapy` |

**Convención de idioma.** El código se escribe en **inglés** (nombres de módulos, clases, funciones, variables y mensajes del compilador) y los **comentarios y docstrings en español**. Este documento y la documentación en `docs/` están en español. Los literales del lenguaje FWL (`allow`, `deny`, `chain`…) son inglés.

## 3. Arquitectura

```
archivo .fwl
   │
   ▼
[parser.py]        Lark: texto → árbol de parseo
   ▼
[transformer.py]   árbol → AST (con línea y columna)
   ▼
[semantics.py]     nombres, tipos, rangos → AST validado + diagnósticos
   ▼
[lowering.py]      AST → IR (Pred sobre conjuntos de intervalos)
   ▼
[normalize.py]     negaciones al interior, DNF → lista de cubos por regla
   ▼
[analysis/]        Z3: sombreadas, solapamientos, imposibles
   ▼
[backends/nft.py]  IR normalizado → texto nftables
   ▼
reglas.nft  ──►  nft -c -f reglas.nft   (verificación)
```

Cada etapa es una función pura que recibe la salida de la anterior. Los errores y advertencias no lanzan excepciones sueltas: se acumulan como `Diagnostic` (sección 4.4).

## 4. El lenguaje FWL

### 4.1 Convenciones léxicas

- Los comentarios empiezan con `#` y llegan hasta el fin de línea.
- Los espacios y saltos de línea se ignoran.
- Cada declaración termina con `;`.
- Las palabras reservadas distinguen mayúsculas y minúsculas y van en minúscula: `define chain policy allow deny reject tcp udp icmp from to sport dport and or not state rate log count`.
- Los nombres (`NAME`) son `[A-Za-z_][A-Za-z0-9_]*` y se usan solo en `define`. Para **usarlos** se escribe `$NOMBRE`.
- Literales:
  - Dirección IPv4: `192.168.1.10`
  - Red CIDR: `10.0.0.0/8`
  - Rango de direcciones: `10.0.0.1-10.0.0.9`
  - Número o puerto: `80`
  - Rango de puertos: `1024-65535`
  - Cadena: `"texto"` (para `log`)

### 4.2 Gramática (Lark)

Archivo `src/fwl/grammar.lark`. Se usa con `Lark(..., parser="lalr", lexer="contextual", propagate_positions=True, maybe_placeholders=True)`.

```lark
start: (define | chain)*

define: "define" NAME "=" set ";"

chain: "chain" CHAIN_NAME "policy" policy_verdict "{" rule* "}"
CHAIN_NAME: "input" | "output" | "forward"

policy_verdict: "allow" -> allow
              | "deny"  -> deny

rule: verdict [condition] modifier* ";"

verdict: "allow"  -> allow
       | "deny"   -> deny
       | "reject" -> reject

?condition: or_expr
?or_expr: and_expr
        | or_expr "or" and_expr     -> or_
?and_expr: not_expr
         | and_expr "and" not_expr  -> and_
?not_expr: atom
         | "not" not_expr           -> not_
?atom: "(" or_expr ")"
     | "tcp"          -> tcp
     | "udp"          -> udp
     | "icmp"         -> icmp
     | "from" set     -> src
     | "to" set       -> dst
     | "sport" set    -> sport
     | "dport" set    -> dport

?modifier: "state" STATE ("," STATE)*  -> state
         | "rate" INT "/" UNIT          -> rate
         | "log" [STRING]               -> log
         | "count"                      -> count
STATE: "new" | "established" | "related" | "invalid"
UNIT: "second" | "minute" | "hour" | "day"

set: "{" element ("," element)* "}"
   | element
?element: IPV4                -> ip
       | IPV4 "/" INT        -> cidr
       | IPV4 "-" IPV4      -> ip_range
       | INT                 -> number
       | INT "-" INT        -> num_range
       | VAR                 -> ref

IPV4.2: /\d{1,3}(\.\d{1,3}){3}/
INT: /\d+/
NAME: /[A-Za-z_][A-Za-z0-9_]*/
VAR: /\$[A-Za-z_][A-Za-z0-9_]*/
COMMENT: /#[^\n]*/
%import common.ESCAPED_STRING -> STRING
%import common.WS
%ignore WS
%ignore COMMENT
```

La precedencia de los operadores es `not` > `and` > `or`, y los paréntesis la modifican. Si el agente encuentra conflictos LALR o de léxico al ejecutarla, debe ajustar la gramática manteniendo el lenguaje descrito en esta sección.

### 4.3 Semántica

**Estructura.** Un archivo contiene definiciones y hasta tres cadenas (`input`, `output`, `forward`), cada una con su política por defecto y una lista **ordenada** de reglas.

**Evaluación.** Un paquete es una tupla de cinco campos:

```latex
p = (\mathrm{proto},\ \mathrm{src},\ \mathrm{dst},\ \mathrm{sport},\ \mathrm{dport})
```

Cada regla i tiene una condición φᵢ y un veredicto vᵢ, y Pᵢ es el conjunto de paquetes que cumplen la regla. Dado un paquete p, se aplica la **primera** regla que coincide:

```latex
i^{*} = \min \{\, i \mid p \in P_i \,\}
```

Si no coincide ninguna regla, se aplica la política por defecto de la cadena.

**Construcciones:**

| Construcción | Significado |
| --- | --- |
| `define N = conjunto;` | Da nombre a un conjunto de direcciones o de puertos. Se usa con `$N`. Solo puede referirse a nombres definidos antes. |
| conjunto | Valor único o `{ a, b, c }`. Cada elemento es una IP, un CIDR, un rango, un número, un rango numérico o una referencia `$N`. Representa la **unión** de sus elementos. Todos los elementos deben ser del mismo tipo: direcciones o puertos. |
| `chain C policy P { ... }` | Cadena `C` con política por defecto `P` (`allow` o `deny`). |
| `allow` / `deny` / `reject` | Aceptar, descartar en silencio o descartar avisando al origen. |
| `tcp`, `udp`, `icmp` | El protocolo IP es 6, 17 o 1. |
| `from S` / `to S` | La dirección de origen o de destino pertenece al conjunto `S`. |
| `sport S` / `dport S` | El puerto de origen o de destino pertenece a `S`. **Implica** protocolo TCP o UDP: `dport S` equivale a (proto ∈ {6, 17}) ∧ (dport ∈ S). |
| `and`, `or`, `not`, `( )` | Combinaciones booleanas de las condiciones. |
| regla sin condición | Coincide con todos los paquetes (por ejemplo `deny;`). |
| `state a, b` | Modificador solo de nftables: el estado de conexión es uno de los indicados. Va **después** de la condición y no puede negarse. |
| `rate N/unidad` | Modificador solo de nftables: la regla solo coincide mientras no se supere esa tasa. Si se supera, el paquete sigue a la siguiente regla. |
| `log ["prefijo"]` | Registra el paquete en el log del kernel. No afecta a si la regla coincide. |
| `count` | Añade un contador de paquetes y bytes. No afecta a si la regla coincide. |

Los modificadores `state` y `rate` actúan como condiciones adicionales conjuntivas, de modo que una regla con ellos coincide solo con un subconjunto de Pᵢ que no se puede calcular de forma estática.

### 4.4 Diagnósticos (errores y advertencias)

Un `Diagnostic` tiene código, severidad, mensaje (en inglés), línea y columna, y una pista opcional. Formato de salida: `archivo.fwl:12:5: error E003: ...` con la línea subrayada (`rich`).

| Código | Severidad | Condición |
| --- | --- | --- |
| E000 | Error | Error de sintaxis (token inesperado, con lo que se esperaba). |
| E001 | Error | Variable `$N` no definida o definida después de su uso. |
| E002 | Error | Nombre definido dos veces. |
| E003 | Error | Tipos incompatibles: conjunto mezclado de direcciones y puertos, o conjunto de puertos usado con `from`/`to`, o de direcciones con `sport`/`dport`. |
| E004 | Error | Valor fuera de rango: octeto mayor que 255, prefijo mayor que 32, CIDR con bits de host distintos de cero, puerto mayor que 65535, o rango invertido (el límite inferior es mayor que el superior). |
| E005 | Error | `rate` con tasa 0. |
| E006 | Error | Cadena declarada dos veces. |
| E007 | Error | Prefijo de `log` inválido (más de 127 caracteres o con comillas, barras invertidas o saltos de línea). |
| E008 | Error | Palabra reservada usada como nombre. |
| E009 | Error | Regla demasiado compleja: su forma DNF supera 256 cubos. |
| E100 | Error | Característica no soportada por el backend elegido. |
| W001 | Advertencia | Regla sombreada: nunca se aplica, porque las anteriores cubren todos sus paquetes. |
| W002 | Advertencia | Solapamiento con conflicto: una regla `allow` y otra `deny` o `reject` comparten paquetes. Gana la primera. Se muestra un paquete de ejemplo. |
| W003 | Advertencia | Regla insatisfacible: ningún paquete puede cumplirla (por ejemplo `tcp and udp`). No se genera. |
| W004 | Advertencia | Regla con `rate` que genera varias reglas nftables: cada una tendrá su propio límite. |

La opción `--strict` convierte las advertencias en errores.

### 4.5 Ejemplo completo

Archivo `examples/server.fwl`. Usa todas las características del lenguaje.

```fwl
# Servidor web con SSH y base de datos restringidos.

define LAN       = 192.168.1.0/24;                           # CIDR
define ADMINS    = { 192.168.1.10, 192.168.1.11,             # IPs sueltas
                     10.8.0.0-10.8.0.255 };                  # rango de direcciones
define BLOCKED   = { 203.0.113.0/24, 198.51.100.7 };         # CIDR + IP
define WEB       = { 80, 443 };                              # puertos
define RESOLVERS = { 8.8.8.8, 1.1.1.1 };
define NETBIOS   = 135-139;                                  # rango de puertos

chain input policy deny {
  allow state established, related;                          # respuestas a conexiones propias
  allow from 127.0.0.0/8;                                     # loopback
  deny from $BLOCKED log "blocked: " count;                   # lista negra, con log y contador
  allow tcp and dport 22 and from $ADMINS
        state new rate 10/minute log "ssh: ";                 # SSH limitado y solo desde administradores
  allow tcp and dport $WEB count;                             # web pública
  allow (tcp or udp) and dport 53 and from $LAN;              # DNS para la red local (or y paréntesis)
  allow udp and sport 53 and from $RESOLVERS;                 # respuestas DNS (sport)
  allow icmp and not from $BLOCKED rate 5/second;             # ping limitado (not)
  deny tcp and dport 3306
       and not (from $LAN or from $ADMINS);                   # MySQL solo desde la red interna
  reject tcp and dport { 23, $NETBIOS };                      # referencias dentro de conjuntos
}

chain output policy allow {
  deny tcp and dport 25 log "smtp-out: ";                     # bloquea correo saliente directo
}

chain forward policy deny {
  allow state established, related;
  allow from $LAN and to 10.0.0.0/8                           # destino (to)
        and tcp and dport $WEB state new;
}
```

**Características cubiertas:** comentarios, `define` con IP, CIDR, rango, puertos y rangos de puertos; referencias `$N` (también dentro de conjuntos); las tres cadenas y ambas políticas; los tres veredictos; los tres protocolos; `from`, `to`, `sport`, `dport`; `and`, `or`, `not` y paréntesis; y los modificadores `state`, `rate`, `log` y `count`.

**Diagnósticos esperados al compilarlo:** una única advertencia W002, entre `deny from $BLOCKED` y `allow tcp and dport $WEB`, porque comparten paquetes (TCP a los puertos 80 o 443 desde una IP bloqueada). Es intencional, ya que la lista negra va primero y gana. Las reglas con `state` o `rate` no cuentan como cobertura para el análisis (sección 7).

Otro archivo, `examples/warnings.fwl`, debe provocar advertencias a propósito:

```fwl
chain input policy deny {
  allow tcp and dport 1-1023;
  deny tcp and dport 22;          # W001: sombreada por la regla 1
  deny from 10.1.0.0/16;
  allow from 10.0.0.0/8;          # W002 con la regla 3 (excepción intencional)
  allow tcp and udp;              # W003: insatisfacible
}
```

Esperado: W001 en la regla 2, W002 entre las reglas 1 y 3 y entre las 3 y 4, y W003 en la regla 5. Además `examples/invalid/` contendrá un archivo por cada error E000 a E009.

### 4.6 Salida nftables esperada para `server.fwl`

Es **ilustrativa**: el formato exacto lo fijan las pruebas *golden* de la sección 10.

```
add table ip fwl
delete table ip fwl
table ip fwl {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state { established, related } accept
    ip saddr 127.0.0.0/8 accept
    ip saddr { 198.51.100.7, 203.0.113.0/24 } log prefix "blocked: " counter drop
    tcp dport 22 ip saddr { 10.8.0.0/24, 192.168.1.10/31 } ct state new limit rate 10/minute log prefix "ssh: " accept
    tcp dport { 80, 443 } counter accept
    meta l4proto { tcp, udp } th dport 53 ip saddr 192.168.1.0/24 accept
    udp sport 53 ip saddr { 1.1.1.1, 8.8.8.8 } accept
    ip protocol icmp ip saddr != { 198.51.100.7, 203.0.113.0/24 } limit rate 5/second accept
    tcp dport 3306 ip saddr != { 10.8.0.0/24, 192.168.1.0/24 } drop
    tcp dport { 23, 135-139 } reject
  }
  chain output {
    type filter hook output priority 0; policy accept;
    tcp dport 25 log prefix "smtp-out: " drop
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state { established, related } accept
    ip saddr 192.168.1.0/24 ip daddr 10.0.0.0/8 tcp dport { 80, 443 } ct state new accept
  }
}
```

Las dos primeras líneas (`add table` y `delete table`) son un idioma de nftables para reemplazar la tabla de forma atómica sin tocar otras tablas del sistema. El agente debe comprobar con `nft -c` que el archivo se acepta tal cual.

## 5. Representación intermedia (IR)

El IR no sabe nada de nftables. Archivo `ir.py`:

```python
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Union

from fwl.intervals import IntervalSet


class Field(Enum):
    PROTO = "proto"   # 8 bits
    SRC = "src"       # 32 bits
    DST = "dst"       # 32 bits
    SPORT = "sport"   # 16 bits
    DPORT = "dport"   # 16 bits


FIELD_BITS: dict[Field, int] = {
    Field.PROTO: 8, Field.SRC: 32, Field.DST: 32, Field.SPORT: 16, Field.DPORT: 16,
}


class Verdict(Enum):
    ALLOW = "allow"
    DENY = "deny"
    REJECT = "reject"


# ---- Predicados (lo que comparten todos los backends) ----
@dataclass(frozen=True)
class Match:
    field: Field
    values: IntervalSet          # el campo pertenece a este conjunto


@dataclass(frozen=True)
class And:
    operands: tuple["Pred", ...]


@dataclass(frozen=True)
class Or:
    operands: tuple["Pred", ...]


@dataclass(frozen=True)
class Not:
    operand: "Pred"


@dataclass(frozen=True)
class TrueP:
    """Coincide con todos los paquetes."""


Pred = Union[Match, And, Or, Not, TrueP]


# ---- Cubo: conjunción de un conjunto por campo (forma normal) ----
@dataclass(frozen=True)
class Cube:
    proto: IntervalSet
    src: IntervalSet
    dst: IntervalSet
    sport: IntervalSet
    dport: IntervalSet
    # métodos: get(field), with_field(field, values), intersect(other), is_empty()


# ---- Extras que solo entiende nftables ----
@dataclass(frozen=True)
class Extras:
    states: frozenset[str] = frozenset()        # new, established, related, invalid
    rate: tuple[int, str] | None = None         # (cantidad, unidad)
    log: bool = False
    log_prefix: str | None = None
    count: bool = False


@dataclass(frozen=True)
class Rule:
    pred: Pred
    verdict: Verdict
    extras: Extras
    line: int                                   # línea del código fuente
    cubes: tuple[Cube, ...] = field(default=())  # los rellena normalize.py


@dataclass(frozen=True)
class Chain:
    name: str                                   # input | output | forward
    policy: Verdict                             # ALLOW o DENY
    rules: tuple[Rule, ...]


@dataclass(frozen=True)
class Policy:
    chains: tuple[Chain, ...]
```

### Módulo `intervals.py`

`IntervalSet` es un conjunto inmutable de enteros representado como una tupla de intervalos cerrados \[lo, hi\], **ordenados, disjuntos y sin intervalos adyacentes** (siempre en forma canónica). Operaciones: `from_ranges`, `union`, `intersect`, `complement(bits)`, `is_empty`, `contains`, iteración sobre intervalos y `full(bits)`. Es la base de todo el IR, y por eso lleva sus propias pruebas por propiedades (sección 10).

## 6. Normalización (`normalize.py`)

El backend nftables no puede escribir una condición booleana arbitraria en una sola regla. La normalización la convierte en una lista de **cubos**, y cada cubo se imprime como una regla nftables:

1. **Reducir `dport`/`sport`** (en `lowering.py`): `dport S` se baja a `And(Match(PROTO, {6, 17}), Match(DPORT, S))`.
2. **Forma normal negativa (NNF):** se empujan los `Not` hacia las hojas con De Morgan. Un `Not(Match(f, S))` se convierte en `Match(f, complemento(S))`, así que `not` desaparece y el conjunto se cierra bajo complemento.
3. **Forma normal disyuntiva (DNF):** se distribuyen los `And` sobre los `Or`. Cada término es un cubo.
4. **Fusión por campo:** dentro de un cubo, las condiciones sobre el mismo campo se intersecan. Si algún conjunto queda vacío, el cubo se descarta. Si no queda ningún cubo, la regla es W003.
5. **Fusión de cubos (optimización opcional):** si dos cubos son iguales salvo en un campo, se unen en uno solo con la unión de ese campo. Así `(tcp or udp) and dport 53` produce una sola regla con `meta l4proto { tcp, udp }`.
6. **Límite:** si la DNF supera 256 cubos, error E009.

La normalización **no cambia el significado**: ese es el invariante que verifican las pruebas.

## 7. Análisis con Z3 (`analysis/`)

Cada regla se codifica como una fórmula sobre vectores de bits, con una variable por campo y una disyunción de cubos. **Atención:** en `z3py` los operadores `<=` y `<` sobre `BitVec` son **con signo**; hay que usar `ULE`/`ULT`.

```python
from z3 import And, BitVec, BitVecVal, Or, Solver, ULE, unsat

WIDTH: dict[str, int] = {"proto": 8, "src": 32, "dst": 32, "sport": 16, "dport": 16}
VARS = {name: BitVec(name, bits) for name, bits in WIDTH.items()}


def encode_set(name: str, intervals: list[tuple[int, int]]):
    """Fórmula: el campo `name` pertenece a la unión de los intervalos."""
    var, bits = VARS[name], WIDTH[name]
    return Or([
        And(ULE(BitVecVal(lo, bits), var), ULE(var, BitVecVal(hi, bits)))
        for lo, hi in intervals
    ])


def is_unsat(formula) -> bool:
    solver = Solver()
    solver.add(formula)
    return solver.check() == unsat
```

Sea Pⱼ el conjunto de paquetes de la regla j. Las comprobaciones son:

**W001, regla sombreada.** La regla j nunca se aplica cuando todos sus paquetes ya los cubren las reglas anteriores:

```latex
P_j \subseteq \bigcup_{i<j} P_i
```

En Z3 se comprueba que `pred_j and not (pred_1 or ... or pred_{j-1})` sea insatisfacible.

**W003, regla insatisfacible.** El conjunto de la regla es vacío: `pred_j` es insatisfacible por sí sola.

**W002, solapamiento con conflicto.** Existe una regla anterior i < j que comparte paquetes con la regla j (`pred_i and pred_j` es satisfacible), con un veredicto `allow` y el otro `deny` o `reject`, y ni i ni j están ya marcadas como W001 o W003. El modelo de Z3 aporta un **paquete de ejemplo** para el mensaje.

**Reglas con extras.** Una regla con `state` o `rate` solo coincide con una parte de sus paquetes, así que **no se usa como cobertura** de reglas posteriores (si se usara, la regla `allow state established, related;` marcaría como sombreadas todas las siguientes). Sí se analizan como regla j. `log` y `count` no afectan a la cobertura.

Los resultados deben coincidir con un **evaluador de referencia** (sección 10), que sirve de oráculo en las pruebas.

## 8. Backend nftables (`backends/nft.py`)

Implementa `emit(policy, table="fwl", family="ip") -> str`. Reglas de generación:

- **Cabecera:** `add table`, `delete table` y `table <familia> <nombre> { ... }`. Cada cadena es `type filter hook <nombre> priority 0; policy <accept|drop>;`. La familia por defecto es `ip` (solo IPv4, por lo que IPv6 no se filtra); con `--family inet` el tráfico IPv6 queda bajo la política de la cadena.
- **Una regla nftables por cubo.** El orden de aparición se conserva.
- **Orden de sentencias dentro de la regla:** coincidencias de protocolo y puertos, de direcciones, `ct state`, `limit rate`, `log prefix`, `counter` y, al final, el veredicto. El límite debe ir antes del `log` y del `counter` para que estos solo cuenten paquetes que pasan el límite.
- **Protocolo y puertos:**

| Cubo | Salida |
| --- | --- |
| proto = {6} con puertos | `tcp dport ...` / `tcp sport ...` |
| proto = {17} con puertos | `udp dport ...` |
| proto = {6, 17} con puertos | `meta l4proto { tcp, udp } th dport ...` |
| proto = {1} / {6} sin puertos | `ip protocol icmp` / `ip protocol tcp` |
| proto completo | no se emite nada |

- **Conjuntos:** un puerto suelto es `80`, un rango `lo-hi` y varios van entre llaves. Una dirección suelta es `1.2.3.4`; si el intervalo está alineado a un prefijo se escribe en CIDR (`a/n`) y, si no, como rango `lo-hi`. Los elementos se ordenan de menor a mayor.
- **Negación:** para cada campo se elige la forma más corta entre `== S` y `!= complemento(S)`, comparando el número de intervalos. Así `not from $BLOCKED` produce `ip saddr != { ... }` y no una lista enorme.
- **Veredictos:** `allow`→`accept`, `deny`→`drop`, `reject`→`reject`. Políticas: `allow`→`accept`, `deny`→`drop`.
- **`rate`** se escribe `limit rate N/unidad`. Como cada cubo es una regla distinta, el límite se aplica por separado a cada una; si la regla tiene más de un cubo se emite **W004**.
- **`log`** se escribe `log prefix "..."` (o `log` sin prefijo). **`count`** se escribe `counter`.

`backends/base.py` define el contrato que servirá a un futuro backend BPF:

```python
from dataclasses import dataclass
from typing import Protocol

from fwl.diagnostics import Diagnostic
from fwl.ir import Policy


@dataclass(frozen=True)
class Capabilities:
    states: bool
    rate: bool
    log: bool
    count: bool
    reject: bool
    chain_policies: bool


class Backend(Protocol):
    name: str
    capabilities: Capabilities

    def emit(self, policy: Policy) -> str: ...


def check_capabilities(policy: Policy, caps: Capabilities) -> list[Diagnostic]:
    """Devuelve un E100 por cada característica que el backend no soporta."""
    ...
```

## 9. Estructura del proyecto

```
fwl/
├── pyproject.toml                # paquete src/, dependencias, ruff, mypy, pytest
├── README.md                     # uso, instalación, ejemplo corto
├── docs/
│   ├── LANGUAGE.md               # especificación del lenguaje (sección 4 de este plan)
│   ├── ARCHITECTURE.md           # pipeline e IR (secciones 3, 5 y 6)
│   └── DIAGNOSTICS.md            # tabla de códigos (sección 4.4)
├── examples/
│   ├── server.fwl                # ejemplo completo (sección 4.5)
│   ├── warnings.fwl              # provoca W001, W002 y W003
│   └── invalid/                  # un archivo por error: e000_syntax.fwl ... e009_complex.fwl
├── src/fwl/
│   ├── __init__.py
│   ├── cli.py                    # typer: check, compile, analyze
│   ├── pipeline.py               # compile_source(text, options) -> resultado + diagnósticos
│   ├── diagnostics.py            # Diagnostic, Severity, Span, renderizado con rich
│   ├── grammar.lark              # gramática de la sección 4.2
│   ├── parser.py                 # instancia de Lark, parse(), conversión de errores a E000
│   ├── ast_nodes.py              # dataclasses del AST con posición
│   ├── transformer.py            # árbol de Lark -> AST
│   ├── semantics.py              # resolución de $N, tipos y rangos (E001 a E008)
│   ├── intervals.py              # IntervalSet
│   ├── ir.py                     # Field, Pred, Cube, Rule, Chain, Policy (sección 5)
│   ├── lowering.py               # AST validado -> IR
│   ├── normalize.py              # NNF, DNF, cubos (sección 6)
│   ├── evaluator.py              # semántica de referencia: Packet y eval_chain()
│   ├── analysis/
│   │   ├── __init__.py
│   │   ├── z3_encoding.py        # codificación a vectores de bits
│   │   └── checks.py             # W001, W002, W003
│   └── backends/
│       ├── __init__.py
│       ├── base.py               # Backend, Capabilities, check_capabilities
│       ├── nft.py                # generador nftables
│       └── bpf/                  # (extensión opcional, vacío en la versión 1)
└── tests/
    ├── conftest.py               # fixtures y estrategias de hypothesis
    ├── test_grammar.py
    ├── test_semantics.py
    ├── test_intervals.py
    ├── test_normalize.py
    ├── test_analysis.py
    ├── test_nft_backend.py
    ├── test_nft_check.py         # integración con nft -c (se omite si no hay nft)
    ├── test_cli.py
    └── golden/
        ├── server.nft            # salida esperada de examples/server.fwl
        └── warnings.txt          # diagnósticos esperados de examples/warnings.fwl
```

### CLI

```
fwl check   FILE                       # parsea y valida, sin generar nada
fwl analyze FILE                       # análisis con Z3
fwl compile FILE --target nft [-o OUT] [--table NAME] [--family ip|inet] [--strict] [--verify]
```

`--verify` ejecuta `unshare -rn nft -c -f OUT` sobre el resultado. Códigos de salida: 0 sin errores, 1 con errores, 2 con advertencias bajo `--strict`.

## 10. Estrategia de pruebas

- **Gramática:** programas válidos e inválidos, con el error E000 esperado y su posición.
- **Semántica:** una prueba por código E001 a E009, usando los archivos de `examples/invalid/`.
- **Intervalos (hypothesis):** con dominios pequeños (por ejemplo 8 bits), las operaciones sobre `IntervalSet` deben coincidir con las de `set` de Python, y el resultado debe estar siempre en forma canónica.
- **Evaluador de referencia (`evaluator.py`):** evalúa un `Packet(proto, src, dst, sport, dport)` contra una cadena con la regla de «primera que coincide». Solo cubre reglas **sin** `state` ni `rate`.
- **Normalización (hypothesis):** para predicados y paquetes aleatorios, evaluar el predicado original y evaluar la unión de sus cubos da el mismo resultado.
- **Análisis:** casos fijos para cada advertencia. Propiedad: si Z3 dice que una regla está sombreada, ningún paquete aleatorio la alcanza en el evaluador; y para cada W002, el paquete de ejemplo realmente pertenece a ambas reglas.
- **Backend nft:** pruebas *golden* (`server.fwl` contra `golden/server.nft`) más pruebas unitarias del formato de conjuntos, CIDR y `!=`.
- **Validación real:** `test_nft_check.py` ejecuta `nft -c` en un *namespace* de red sobre las salidas de todos los ejemplos válidos. Se omite si `nft` o `unshare` no están disponibles.
- **Opcional, de extremo a extremo:** cargar las reglas en un *namespace* con un par `veth` y enviar paquetes con `scapy` para comprobar que se aceptan o descartan como predice el evaluador.

## 11. Plan por fases

El orden busca tener un **compilador funcionando de punta a punta cuanto antes** y añadir valor después.

| Fase | Trabajo | Criterio de aceptación | Esfuerzo |
| --- | --- | --- | --- |
| 0 | `pyproject.toml`, estructura de carpetas, `ruff`, `mypy` y `pytest` funcionando, `diagnostics.py` | `pytest` y `mypy --strict` pasan en el esqueleto | S |
| 1 | `grammar.lark`, `parser.py`, `ast_nodes.py`, `transformer.py` | `server.fwl` y `warnings.fwl` producen un AST. Los errores de sintaxis se reportan como E000 con posición. | M |
| 2 | `semantics.py` | Todos los archivos de `examples/invalid/` producen su código de error. | M |
| 3 | `intervals.py`, `ir.py`, `lowering.py`, `normalize.py` | Pruebas de propiedades de intervalos y de normalización en verde. | L |
| 4 | `backends/nft.py`, `pipeline.py`, CLI (`check`, `compile`) | `fwl compile examples/server.fwl --target nft --verify` genera un archivo que `nft -c` acepta y que coincide con la salida *golden*. | L |
| 5 | `analysis/`, `evaluator.py`, comando `analyze` | `warnings.fwl` produce exactamente los W001, W002 y W003 esperados. `server.fwl` produce solo la W002 descrita. | M |
| 6 | Capacidades de backend, `--strict`, mensajes con `rich`, README y `docs/` | Documentación completa. Cobertura de pruebas razonable en todos los módulos. | S |
| 7 (opcional) | Backend BPF (sección 13) | Las pruebas de equivalencia entre IR y bytecode pasan. | L |

Entregable mínimo: fases 0 a 4. Entregable recomendado: fases 0 a 6.

## 12. Instrucciones para el agente de desarrollo

1. **Esta especificación manda.** Si algo es ambiguo o contradictorio (especialmente la gramática de Lark), proponer el ajuste mínimo y documentarlo en `docs/`, sin cambiar el lenguaje descrito en la sección 4 sin consultar.
2. **Trabajar por fases** en el orden de la sección 11. No empezar una fase sin que la anterior tenga sus pruebas en verde.
3. **Escribir las pruebas junto con el código**, no al final. Cada módulo nuevo entra con sus pruebas.
4. **Idioma del código:** nombres de módulos, clases, funciones, variables y mensajes de diagnóstico en **inglés**; **comentarios y docstrings en español**. Los fragmentos de código de este documento ya siguen esa convención.
5. **Estilo:** anotaciones de tipos en todo, `dataclasses` inmutables, funciones cortas y puras, sin estado global. El código debe ser **autocontenido y legible**: todas las variables declaradas, nombres descriptivos y sin atajos que oculten qué hace cada paso.
6. **Los errores son datos, no excepciones:** las etapas devuelven diagnósticos acumulados; solo se lanza una excepción por errores internos del compilador.
7. **Comprobaciones antes de dar una fase por terminada:** `ruff check`, `mypy --strict`, `pytest`.
8. **Z3:** usar siempre `ULE`/`ULT` y no los operadores de Python para comparar vectores de bits.
9. **No ejecutar nunca `nft` sin `-c` ni fuera de un *namespace* de red.** El proyecto solo valida, no aplica reglas al sistema.

## 13. Extensión opcional: backend BPF

Solo si sobra tiempo. Reutiliza el mismo IR y no depende del backend nftables.

- **Qué genera:** para **una cadena** elegida, un programa de BPF clásico que devuelve un valor distinto de cero cuando la política aceptaría el paquete y cero en otro caso. Se obtiene colapsando la cadena con la regla de «primera que coincide» y la política por defecto en un único predicado, que luego se convierte en cadenas de comparaciones con saltos.
- **Qué soporta:** solo campos de cabecera. Las reglas con `state`, `rate`, `log`, `count` o `reject` producen E100 con `--target bpf`.
- **Piezas:** generador de instrucciones con resolución de etiquetas y saltos, un intérprete propio de BPF clásico (unas 100 líneas) y comparación de casos simples con `tcpdump -d`.
- **Prueba central:** para cualquier paquete p generado por `hypothesis` o construido con `scapy`, la evaluación en el IR y la ejecución del bytecode deben coincidir:

```latex
\mathrm{eval}_{\mathrm{IR}}(\mathrm{chain}, p) = \big[\, \mathrm{run}_{\mathrm{BPF}}(\mathrm{code}, p) \neq 0 \,\big]
```

## 14. Limitaciones conocidas de la versión 1

- Solo IPv4. Con `--family ip` el tráfico IPv6 no pasa por las reglas.
- Las reglas se evalúan sin interfaces (el ejemplo usa `from 127.0.0.0/8` para el loopback en lugar de `iif lo`).
- `rate` se aplica por regla nftables generada, no por regla FWL, cuando hay varios cubos (W004).
- El evaluador de referencia y el análisis son exactos solo para reglas sin `state` ni `rate`. Con ellas se usa una aproximación conservadora que evita falsas advertencias.
