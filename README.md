# FWL

Compilador de un lenguaje pequeño y legible para describir políticas de filtrado IPv4 y generar reglas nftables.

## Instalación

```console
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
```

## Uso

```console
fwl check examples/server.fwl
fwl analyze examples/warnings.fwl
fwl compile examples/server.fwl --target nft -o rules.nft --verify
fwl compile examples/server.fwl --target nft --table firewall --family inet
```

- `check`: parsea y valida, sin generar reglas.
- `analyze`: ejecuta el análisis con Z3 y muestra W001, W002 y W003.
- `compile`: valida, analiza y genera nftables. `--verify` ejecuta `unshare -rn nft -c -f` sobre el resultado; nunca aplica reglas al sistema.
- `--strict` convierte las advertencias en errores. Códigos de salida: `0` sin errores, `1` con errores, `2` con advertencias bajo `--strict`.
- `--family inet` genera una tabla `inet`, pero restringe cada regla a IPv4 con `meta nfproto ipv4`; FWL todavía no soporta reglas IPv6.
- `rate` solo es válido en reglas `allow`; usarlo con `deny` o `reject` produce `E010`.

## Ejemplo breve

```fwl
define LAN = 192.168.1.0/24;
define WEB = { 80, 443 };

chain input policy deny {
  allow state established, related;
  allow tcp and dport $WEB and from $LAN;
  deny;
}
```

```console
fwl compile example.fwl --target nft
```

## Documentación

- [Lenguaje](docs/LANGUAGE.md)
- [Arquitectura](docs/ARCHITECTURE.md)
- [Diagnósticos](docs/DIAGNOSTICS.md)

El backend BPF de la sección 13 del plan no forma parte de esta versión.
