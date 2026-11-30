"""compiler — compile execution and the compile cache.

``compile.py`` compiles source and compares the object against target bytes.
``toolchain.py`` resolves profiles and runs local image-backed or vendored
native compilers. ``compile.py`` also dispatches remote compiles. ``cache.py``
stores eligible results, and ``overrides.py`` and ``context.py`` resolve flags
and declarations.

Import submodules by name (``rebrew.compiler.compile``, …); this package
exports no public names of its own.
"""

__all__: list[str] = []
