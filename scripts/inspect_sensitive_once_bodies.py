# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bind native Once protocol facts to reviewed Rust 1.100.1 implementations."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re

from resolve_sensitive_stack_calls import SYMBOL, arguments, operand
from sensitive_stack_symbols import origin

# Each digest covers the complete protocol body, including claim, wait,
# callback, completion and unwind paths. Metadata/attribute references and local
# spelling are excluded; the model does not rely on their extra restrictions.
# Instructions, constants, operand bindings and call identities remain pinned.
# Unknown compiler bodies reject;
# these facts never replace a machine frame or remove a call edge.
REVIEWED_ONCE_BODIES = {
    ('x86_64-unknown-linux-gnu', 'futex', 3): '2bd5aae1c0cf59f6cad1a3cc942d641bfccbe321c3edbf3cc6440bca81348efb',
    ('i686-linux-android', 'futex', 3): 'e9639acec8e21b41e80cb00ddb996aa251212352c3176e902f6b08635439de89',
    ('aarch64-apple-ios-sim', 'queue', 3): 'a19fc5ad9c13c03bf74ba29574e219548d1bd7d1df46da6911acc64d95afd363',
    ('x86_64-apple-ios', 'queue', 3): 'cad37a06a9a43dc74c7191a54d7d48e5cd7888401006220cd2fb24479d354c9a',
    ('x86_64-apple-darwin', 'queue', 3): '072c1800bac3380dbb57a7b84966283571c059419caab219ba1e06dad735d62e',
    ('armv7-linux-androideabi', 'futex', 3): '077ce0b8e5b81e4c50b5063702ae43a8a5be607f0f518467956073b3f4f2d08e',
    ('x86_64-linux-android', 'futex', 3): 'a97c5610078004f03bab6e1fbdccbf0664d2145412b0ea2bed021e0b138f1432',
    ('aarch64-apple-ios', 'queue', 3): 'fdf14dd2c15c0f340e838084c7c695721238c4f0a8eaf0b229de36a811784945',
    ('aarch64-linux-android', 'futex', 3): '447365c2e446c348ecf152d2c4df3a18b4df4c634a618ba5e5b467f13683d364',
    ('aarch64-apple-ios', 'queue', 5): 'c4f754eb492959ccd5f51e7d58e065e867ff2aa610e7412197b09f7f476c69ee',
    ('aarch64-apple-ios-sim', 'queue', 5): 'a924d3223a8690c4cb3e229a0f137ea3ba61985636aeca6da3c3ee1f7b324135',
    ('aarch64-linux-android', 'futex', 5): '1bcf4f5a25dce9a6df78916d87c0008f4ec8a39ed14d323bedbe6dd0c7e3d7bc',
    ('armv7-linux-androideabi', 'futex', 5): '96c58c360de2c856883df5ef20029781c50ee768c5bae587d5322737a1040891',
    ('i686-linux-android', 'futex', 5): 'c32786f26f1ba45ce82affe718356529bd7ea24b9c9c52d6690f3bd79a9e3331',
    ('x86_64-apple-darwin', 'queue', 5): '4af4d49d555acba43dc61cf198e85bddcd3b05010b4a734e65664fa0b493395d',
    ('x86_64-apple-ios', 'queue', 5): '3cdbb313625b100040609f2cbfe4bbf5b862ab814f6fccca8bac257c14b38df0',
    ('x86_64-linux-android', 'futex', 5): '41c712610d8f1e266dcd8fbd689122db0b1dc7903d3a01c837db5e9465d9e132',
    ('aarch64-apple-darwin', 'queue', 3): 'e14f63b6591beda8322fbd1d588e847a53cc9373b09f949210b63b52f1bdec9f',
    ('aarch64-apple-darwin', 'queue', 5): 'ffdfa3f22bd41e40e5dff09a8a16c4ed9f6e55d950c4d95d1a65883b38963b02',
    ('aarch64-unknown-linux-gnu', 'futex', 3): '85588f6a7170ca7fcd4e5e61e60cfc34552dc5eea312f64fb8b0d98a9b9ba903',
    ('aarch64-unknown-linux-gnu', 'futex', 5): 'e1083639ba0d500ca92a665c14bc45d2c3afd7961acf25ae665bda3a46da4bab',
    ('x86_64-unknown-linux-gnu', 'futex', 5): '3720b03cd8a485a01f746d43be1c994d031cb956378e7c510bd4b7bd50db0885',
    ('x86_64-pc-windows-msvc', 'futex', 3): 'd3fa63392bd22d83fcbcacea39744da36aa17907fc9f37b1db29372da903bc65',
    ('x86_64-pc-windows-msvc', 'futex', 5): 'dcad66f88eb8ef20be23e54100c506fb885b07f2824b13f10b69ec15fc4b1d0b',
}
REVIEWED_RUST_PERSONALITIES = {
    'aarch64-apple-ios': {'d95164aab3f5774651dc62273d110bbe668436c0a436b0953c856c72a6afe38e', '0356e4006413d152554b90b1f153cb8bdd586a39e7663f5ed38566e9d8f703c3'},
    'aarch64-apple-ios-sim': {'531e689451e6c664368567903802b2d66ce271fd0d432e3431b3a47ce98ef62b',
                              'eaa8401dc3c5306ea6bb22eb1da2c4fef504a4c6065b7a5b4babb5df72096630'},
    'aarch64-linux-android': {'35c6e61a3bd8145842cf29113548211783b80d068d306133a66fca93547f8580', 'aa7d89e5d24c72b9aca04dea14a3c19ce56aa37202d707e49c102d001a54fa0a'},
    'armv7-linux-androideabi': {'c58e02132a46e3552b8671af3eecee3132b2e285f7ffcd778c2713b6f0c37169',
                              '7cf435c3e9434b3f77e773e4cd057b8dd4133fe9c48da774911713ac24fe3f4f'},
    'i686-linux-android': {'cee71f91b84f21756121ea1ff0ab90f73cca7b3ea9b7e7c69277d002b66d1df3',
                           'cfda87d1182eb7591b1d29e5ef4090cee398e979b7576edb90f52d4dc8b9a8ad'},
    'x86_64-apple-darwin': {'cad8e1e135b07afdc47b7db4fd03dab0ccad1a419e54c4852ce0f20a66951876',
                            'eea4999144a37a68ec055fc32e109b39e99fc0d72adb9373076632a6fd75b4ab'},
    'x86_64-apple-ios': {'3d96be7a8607d86e23eed782b4b494182c6b11118c48267331028cb345c248ce',
                         'f77424eba9f54976eb45f8594ace5438776b9aadfbb8bc9b79b0bebc8658bdae'},
    'x86_64-linux-android': {'5b6ef2ae648ef8519b7a8ff20cb7e123064c98b39675e651aa627a6abe2a80b0',
                             '5fb03fbab9beae8f37ed66a4d5338459c2703e2d31a3e5a2f16adaf29a0c138a'},
    'aarch64-apple-darwin': {'b3e9dedbb51bbe633fa054cdea4c3b12d65a1b9882e8936d4084359375118dc9',
                             'e4806c0e27bcc2d4498350587cfe5606a7f8cec861996eb09d4dc1ac08ef6625'},
    'aarch64-unknown-linux-gnu': {'23ce452fbd4d52fbb090af083bb3141ac41042041bc72f2ff78e7e89c9d64a6f',
                                 '5bea8369e130694475f6db1231509c6a4a210aaf3cf47f5383723485e775f94a'},
    'x86_64-unknown-linux-gnu': {'d03b7e61bdf223ee5f259ecfba2194b643ce5889eb6d8100efd0c0a7819fc9f1',
                                 'b7a9b8108cd7e2b349b0c7e072859e2d116b6e6d1867abd447c45a1ca4661e0d'},
}
REVIEWED_QUEUE_DROPS = {
    'aarch64-apple-ios': {'0dc9f6e9fc13d19e4da9fa7f9f87914da9ebb513d6dfe5ce89f34dc1fff79a2e', 'e15c361bc4a2925c3900cab57d373b8ab0636db57de9f2a4bc37078cada4f817'},
    'aarch64-apple-ios-sim': {'99e9ceb522e7a93cbc3e9f3dd01037102bfce22e6dc6237da0934e8084463ee7',
                              '1231a1921313a4e9d79ba19912b795445e3ab32ac0e69537dad6317c846e1c75'},
    'x86_64-apple-darwin': {'636ffa4317199aa0569cbbcef0b1bf634e05d63fb3e05229e433df191fd5d208',
                             'd4c2d658519d9e7b20f8a9edb0b3a6eb2d71be567dab587a2d6f9dbd3e7efa5f'},
    'x86_64-apple-ios': {'81a47ee4ce187ee85dcd3339b1880bd27fe4c6e0d062d1f7810c58b21b8ae3c1',
                          '22fc6b3298ac64325c77c02c8e1bf5e30501fdcdd94004a34c9fee5a413139ef'},
    'aarch64-apple-darwin': {'c9fcf62b715f0e3f56f260a2d21a05e2e8c3a0569169963e7fc5618b1a85489b',
                             '958eb856121a76f1e09da483a4571dcffddfb4c16a1cd35b84f0f0b12dfaa9c7'},
}


def model_target(target: str | None) -> str | None:
    # Deployment versions are LLVM spellings, rather than distinct Rust
    # targets. Exact target-specific protocol bodies remain pinned below.
    if target is None:
        return None
    darwin = re.fullmatch(r'(arm64|x86_64)-apple-macosx\d+(?:\.\d+)*', target)
    if darwin:
        return ('aarch64' if darwin[1] == 'arm64' else darwin[1]) + '-apple-darwin'
    ios = re.fullmatch(r'(arm64|x86_64)-apple-ios\d+(?:\.\d+)*(-simulator)?', target)
    if ios:
        if ios[1] == 'x86_64':
            return 'x86_64-apple-ios' if ios[2] else target
        return 'aarch64-apple-ios-sim' if ios[2] else 'aarch64-apple-ios'
    android = {'aarch64-unknown-linux-android': 'aarch64-linux-android',
               'arm-none-linux-android': 'armv7-linux-androideabi',
               'i686-unknown-linux-android': 'i686-linux-android',
               'x86_64-unknown-linux-android': 'x86_64-linux-android'}
    return android.get(target, target)


def body_key(header: str, body: str) -> str:
    names = {operand(arg): f'p{index}' for index, arg in enumerate(arguments(header)) if operand(arg)}
    source = re.sub(r'\$module\$\d+', '', body)
    source = re.sub(r', ![\w.-]+ !\d+', '', source)
    source = re.sub(r' #[0-9]+\b', '', source)
    source = re.sub(r'(@llvm\.experimental\.noalias\.scope\.decl\(metadata )!\d+\b',
                    r'\g<1>!0', source)

    def local(match):
        name = match[0]
        if name not in names:
            names[name] = f'v{len(names)}'
        return '%' + names[name]

    lines = []
    for raw in source.splitlines():
        line = raw.split(';', 1)[0].strip()
        if line:
            line = re.sub(rf'^({SYMBOL}):', r'%\1:', line)
            lines.append(' '.join(re.sub(rf'%{SYMBOL}', local, line).split()))
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest()


def external_bindings_match(callbacks, body: str) -> bool:
    for name in re.findall(rf'\b(?:call|invoke)\b[^@\n]*@({SYMBOL})\(', body):
        canonical = re.sub(r'\$module\$\d+', '', name)
        if origin(canonical) == 'external' and (
                name != canonical or name in callbacks.functions or name in callbacks.globals):
            return False
    return True


def personality_matches(callbacks, header: str, *, required: bool) -> bool:
    actual = re.search(rf'\bpersonality ptr @({SYMBOL})(?: |$)', header)
    if actual is None:
        return not required
    expected = '__CxxFrameHandler3' if callbacks.target == 'x86_64-pc-windows-msvc' else 'rust_eh_personality'
    if actual[1] != expected or expected in callbacks.globals:
        return False
    if expected in callbacks.functions:
        definition, body = callbacks.functions[expected]
        own_personality = re.search(rf'\bpersonality ptr @({SYMBOL})(?: |$)', definition)
        return (own_personality is not None and own_personality[1] == expected
                and body_key(definition, body) in REVIEWED_RUST_PERSONALITIES.get(model_target(callbacks.target), set())
                and external_bindings_match(callbacks, body))
    return True


@dataclass(frozen=True)
class OnceBody:
    state: str
    capture: str
    vtable: str
    completion: str
    callback: str
    callback_line: str
    poison_offset: int
    state_bytes: int
    kind: str


def native_once_body(callbacks, owner: str) -> OnceBody | None:
    source = callbacks.contexts.get(owner, owner).split('$module$', 1)[0]
    if origin(source) != 'std' or not source.endswith('4Once4call'):
        return None
    kind = 'futex' if '3sys4sync4once5futex' in source else 'queue' if '3sys4sync4once5queue' in source else None
    header, body = callbacks.functions[owner]
    params = arguments(header)
    expected = REVIEWED_ONCE_BODIES.get((model_target(callbacks.target), kind, len(params)))
    if expected is None or body_key(header, body) != expected:
        return None
    if not personality_matches(callbacks, header, required=True) or not external_bindings_match(callbacks, body):
        return None
    capture_index, vtable_index = (1, 2) if len(params) == 3 else (2, 3)
    selected = [operand(params[index]) for index in (0, capture_index, vtable_index)]
    if any(value is None for value in selected):
        return None
    calls = [(line.strip(), match[1]) for line in body.splitlines()
             if (match := re.search(rf'\b(?:call|invoke)\b[^@]*?(%{SYMBOL})\(', line))]
    if len(calls) != 1:
        return None
    line, callback = calls[0]
    args = arguments(line)
    if len(args) != 2 or operand(args[0]) != selected[1]:
        return None
    completion = operand(args[1])
    if completion is None:
        return None
    direct = set(re.findall(rf'\b(?:call|invoke)\b[^@\n]*@({SYMBOL})\(', body))
    if kind == 'queue':
        drops = {name for name in direct if '11WaiterQueue' in name and name.endswith('4drop')}
        if len(drops) != 1:
            return None
        for name in drops:
            if (name not in callbacks.functions
                    or body_key(*callbacks.functions[name]) not in REVIEWED_QUEUE_DROPS.get(model_target(callbacks.target), set())
                    or not external_bindings_match(callbacks, callbacks.functions[name][1])
                    or not personality_matches(callbacks, callbacks.functions[name][0], required=False)):
                return None
    return OnceBody(selected[0], selected[1], selected[2], completion, callback, line,
                    4 if kind == 'futex' else callbacks.pointer_bytes,
                    4 if kind == 'futex' else callbacks.pointer_bytes, kind)
