# Compatibility shim: the metadata lives in pyproject.toml.
# Older setuptools (< 61, e.g. the one bundled with macOS Python 3.9) cannot read
# the [project] table, so we pass the same metadata explicitly only in that case.
import setuptools
from setuptools import setup

kwargs = {}
if int(setuptools.__version__.split(".")[0]) < 61:
    kwargs = dict(
        name="letmecook",
        version="0.1.1",
        packages=["letmecook"],
        python_requires=">=3.9",
        entry_points={"console_scripts": ["letmecook=letmecook.cli:main"]},
    )
setup(**kwargs)
