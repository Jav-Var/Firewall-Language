"""Codificación de cubos del IR como vectores de bits de Z3."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from z3 import ULE, BitVec, BitVecVal, BoolVal, Solver, sat, unsat
from z3 import And as ZAnd
from z3 import Or as ZOr

from fwl.evaluator import Packet
from fwl.intervals import IntervalSet
from fwl.ir import FIELD_BITS, Cube, Field, Rule

Formula = Any
Model = Any


@dataclass(frozen=True)
class Encoding:
    """Variables Z3 y fórmulas de una comprobación."""

    variables: dict[Field, Any]

    def encode_set(self, field: Field, values: IntervalSet) -> Formula:
        """Codifica la pertenencia de un campo a un conjunto de intervalos."""
        variable = self.variables[field]
        bits = FIELD_BITS[field]
        terms = [
            ZAnd(
                ULE(BitVecVal(low, bits), variable),
                ULE(variable, BitVecVal(high, bits)),
            )
            for low, high in values
        ]
        return ZOr(terms) if terms else BoolVal(False)

    def encode_cube(self, cube: Cube) -> Formula:
        """Codifica un cubo como conjunción de sus cinco campos."""
        return ZAnd([self.encode_set(field, cube.get(field)) for field in Field])

    def encode_rule(self, rule: Rule) -> Formula:
        """Codifica la disyunción de los cubos de una regla."""
        if not rule.cubes:
            return BoolVal(False)
        return ZOr([self.encode_cube(cube) for cube in rule.cubes])

    def packet_from_model(self, model: Model) -> Packet:
        """Convierte un modelo de Z3 en un paquete de referencia."""
        values = {
            field: model.eval(self.variables[field], model_completion=True).as_long()
            for field in Field
        }
        return Packet(
            proto=values[Field.PROTO],
            src=values[Field.SRC],
            dst=values[Field.DST],
            sport=values[Field.SPORT],
            dport=values[Field.DPORT],
        )


def new_encoding() -> Encoding:
    """Crea variables frescas para una comprobación."""
    variables = {
        field: BitVec(field.value, bits) for field, bits in FIELD_BITS.items()
    }
    return Encoding(variables)


def is_unsat(formula: Formula) -> bool:
    """Indica si una fórmula es insatisfacible."""
    solver = Solver()
    solver.add(formula)
    return bool(solver.check() == unsat)


def find_model(formula: Formula) -> Model | None:
    """Devuelve un modelo satisfaciente o `None`."""
    solver = Solver()
    solver.add(formula)
    if solver.check() != sat:
        return None
    return solver.model()
