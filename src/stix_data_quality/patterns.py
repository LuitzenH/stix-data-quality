"""STIX pattern validation and analysis in a single parse."""

from .deps import run_validator


# Single-parse pattern analysis: the same steps as stix2patterns'
# run_validator (v2.1), plus the structure needed for overlap and multihash
# checks (comparisons, AND/OR between comparisons, observation operators,
# qualifiers). Falls back to run_validator if the internals are not available.
try:
    from antlr4 import CommonTokenStream, InputStream, ParseTreeWalker
    from stix2patterns.exceptions import STIXPatternErrorListener
    from stix2patterns.helpers import brackets_check
    from stix2patterns.v21 import object_validator as _pattern_object_validator
    from stix2patterns.v21.grammars.STIXPatternLexer import STIXPatternLexer
    from stix2patterns.v21.grammars.STIXPatternListener import STIXPatternListener
    from stix2patterns.v21.grammars.STIXPatternParser import STIXPatternParser
    from stix2patterns.v21.inspector import InspectionListener
    from stix2patterns.v21.validator import DuplicateQualifierTypeError, ValidationListener

    class _BooleanListener(STIXPatternListener):
        """Records AND/OR used *between comparisons* (inside [ ])."""

        def __init__(self):
            self.ops = set()

        def exitComparisonExpression(self, ctx):
            if ctx.OR():
                self.ops.add("OR")

        def exitComparisonExpressionAnd(self, ctx):
            if ctx.AND():
                self.ops.add("AND")

    _SINGLE_PARSE = True
except ImportError:  # pragma: no cover - depends on stix2-patterns internals
    _SINGLE_PARSE = False


def analyze_pattern(pattern):
    """Validate a STIX 2.1 pattern and return (errors, info).

    errors: identical to stix2patterns.validator.run_validator(pattern, "2.1").
    info:   None when the pattern does not parse, else a dict with
            comparisons [(object type, path list, operator, literal)],
            observation_ops, qualifiers and comparison_ops (AND/OR inside [ ]).
    """
    if not _SINGLE_PARSE:
        return run_validator(pattern, stix_version="2.1"), None
    err_listener = STIXPatternErrorListener()
    lexer = STIXPatternLexer(InputStream(pattern))
    lexer.removeErrorListeners()
    parser = STIXPatternParser(CommonTokenStream(lexer))
    parser.removeErrorListeners()
    parser.addErrorListener(err_listener)
    for i, lit_name in enumerate(parser.literalNames):
        if lit_name == "<INVALID>":
            parser.literalNames[i] = parser.symbolicNames[i]
    tree = parser.pattern()
    info = None
    if not err_listener.err_strings:
        inspection, booleans = InspectionListener(), _BooleanListener()
        ParseTreeWalker.DEFAULT.walk(inspection, tree)
        ParseTreeWalker.DEFAULT.walk(booleans, tree)
        data = inspection.pattern_data()
        result = _pattern_object_validator.verify_object(data)
        if result:
            err_listener.err_strings.extend(result)
        try:
            ParseTreeWalker.DEFAULT.walk(ValidationListener(), tree)
        except DuplicateQualifierTypeError as exc:
            err_listener.err_strings.insert(0, "FAIL: " + exc.args[0])
        info = {
            "comparisons": [(otype, list(path), op, value)
                            for otype, items in data.comparisons.items()
                            for path, op, value in items],
            "observation_ops": set(data.observation_ops),
            "qualifiers": set(data.qualifiers),
            "comparison_ops": booleans.ops,
        }
    errors = err_listener.err_strings
    if not brackets_check(pattern):
        errors.insert(0, "FAIL: Error found at line 1:0. input is missing square brackets")
    return errors, info
