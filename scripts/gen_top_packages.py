#!/usr/bin/env python3
"""Regenerate src/datasets/top-npm-packages.yaml or top-pypi-packages.yaml.

Entries are the most used packages, plus EXTRA. Lookalikes are packages one
edit from an entry that the same rankings list further down, plus REVIEWED.

Nothing else is exempted for existing: a squat is published too, and its
downloads and age prove little (`expres` and `loadsh` have had thousands of
downloads a month for years, all of them misspellings).

    python3 scripts/gen_top_packages.py npm > src/datasets/top-npm-packages.yaml
    python3 scripts/gen_top_packages.py pypi > src/datasets/top-pypi-packages.yaml
"""
import json
import re
import sys

from gen_top_cpan import fetch, normalize, one_edit

TOP = 1000
# Below this, one edit reaches unrelated names. EXTRA may go shorter.
MIN_LENGTH = 6

NPM = "https://cdn.jsdelivr.net/npm/npm-high-impact/lib/"
PYPI = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"

# Names typosquat campaigns target that the rankings or MIN_LENGTH leave out.
EXTRA = {
    "npm": """
        @solana/web3.js async axios bitcoinjs-lib chalk colors commander debug discord.js eslint
        ethers express hardhat lodash moment puppeteer react request typescript underscore webpack
    """,
    "pypi": """
        attrs babel bitcoinlib boto3 click crytic-compile discord discord-py django eth-abi
        eth-account eth-utils figlet flask httpx idna keras lxml numpy pyfiglet pyjwt pytz redis
        rich scipy solana telethon tensorflow torch tqdm web3 wheel
    """,
}
# Packages a person checked: each has a repository and a purpose of its own.
REVIEWED = {
    "npm": """
        @vitejs/plugin-vue2-jsx CBuffer archive args-parser asynct babel-preset-preact babel-test
        bcrypto binding bs-mocha catchify childprocess cjs-loader color colord confit copy-files
        cose-js crypto-es crypto-ts crypto2 cson-loader csv-loader dts-jest dts-loader eclint
        enquire es-jest eslint-config-standard-preact eslint-plugin-fest eslint-plugin-htm
        eslint-plugin-i eslint-plugin-json5 eslint-react esplint event eventy extend2 extent
        fs-nextra gaxios gulp-bless gulp-eslint7 gulp-jslint gulp-scss highlightjs hson-loader htl-loader
        http-serve http2-proxy httpserver httpx-server inherit inquirer2 is-node jcanvas
        jest-xunit jison-loader json-file json5-loader jsonc-loader jsxhint
        karma-phantomjs2-launcher kea-router koa-route lodash3 lrucache marker masked mime-type
        mkdir mkdir-p mpromise msbuild nano-id nexpect node-uid nodeman nollup normalize-scss
        ntypescript phantomas preact precommit preact-helmet preact-redux preact-router
        preact-transition-group prettier-tslint prettierx promis promish ps-node qhistory react-if
        react-router5 react-vis replace-in-files requests requires reqwest
        rollup-plugin-typescript3 rollup-plugin-vue2 schart.js scrypt server short-id standardx
        standart stlint storyblok styles stylelint-rscss tap-in through3 ts-yaml
        tslint tslint-config-airbnb-base tslint-webpack-plugin ttypescript typing urljoin
        vue-draggable vue-esc vue-toc vuex-class-component vuex-i18n vux-loader xml2ts xmljs
        zcanvas
    """,
    # `http` is the standard library module, `https` begins an address, `python`
    # is the interpreter, and `py.test` is a name pytest answers to.
    "pypi": "boto http https py.test pyaml python",
}
# In the rankings only because people misspell the entry.
MISSPELLINGS = {"npm": "", "pypi": "pyyml tdqm"}


def ranking(registry):
    """Package names, most used first."""
    if registry == "pypi":
        return [row["project"] for row in json.loads(fetch(PYPI))["rows"]]
    # JavaScript arrays of string literals: read, never run.
    return [
        name
        for file in ("top-dependent.js", "top.js")
        for name in re.findall(r"^\s*'([^']+)',?$", fetch(NPM + file).decode(), re.M)
    ]


def main():
    if sys.argv[1:] not in (["npm"], ["pypi"]):
        sys.exit(__doc__)
    registry = sys.argv[1]
    ranked = ranking(registry)
    if len(ranked) < 10 * TOP:
        sys.exit(f"only {len(ranked)} names ranked; has the source changed?")

    entries = {
        normalize(name): name
        for name in ranked[:TOP]
        if len(name.rsplit("/", 1)[-1]) >= MIN_LENGTH
    }
    entries.update({normalize(name): name for name in EXTRA[registry].split()})
    near = {edit for key in entries for edit in one_edit(key)}
    lookalikes = {
        normalize(name): name
        for name in [*ranked, *REVIEWED[registry].split()]
        if normalize(name) in near
        and normalize(name) not in entries
        and name not in MISSPELLINGS[registry].split()
    }

    def listing(names):
        for name in sorted(names.values(), key=str.lower):
            print(f"  - {name}" if name[0].isalpha() else f'  - "{name}"')

    kind = {"npm": "npm packages the most others depend on", "pypi": "most downloaded PyPI projects"}
    print(f"# The {kind[registry]}, and a few more that typosquat campaigns target.")
    print(f"# Used by `is: {{typo_of: top-{registry}-packages}}`.")
    print("# Written by scripts/gen_top_packages.py; edit the lists there.")
    print("entries:")
    listing(entries)
    print("# Established packages one edit from an entry: never typos.")
    print("lookalikes:")
    listing(lookalikes)
    print(f"{len(entries)} entries, {len(lookalikes)} lookalikes", file=sys.stderr)


if __name__ == "__main__":
    main()
