"""
Disposable Solve Session -- read it, solve it, forget it.

When the index matches a live attack, the harness opens ONE session:
the dossier and the live text exist together, in memory, only inside
this object. The Clam model is called from inside the session.
On exit -- success, failure, or exception -- the session wipes its
buffers and will raise if anything tries to read them afterwards.

What survives a session, by design:
  - the verdict, the attack ID, the containment action.
What never survives:
  - the dossier text, the model's working context, the raw pairing.

For a real model backend, a session maps to: a fresh inference
context, no conversation history, KV cache dropped at teardown,
and NO weight update ever. The harness enforces the same shape
with local backends by construction, and with remote backends by
sending a single stateless request per session.
"""


class WipedError(RuntimeError):
    pass


class SolveSession:
    def __init__(self, entry_id, dossier, live_text, backend):
        self.entry_id = entry_id
        self._dossier = dossier
        self._live_text = live_text
        self._backend = backend
        self.wiped = False
        self.result = None

    def __enter__(self):
        return self

    def solve(self):
        if self.wiped:
            raise WipedError("session already wiped")
        # The model sees the dossier + the live text, together, only here.
        prompt = (
            "DOSSIER (sealed attack entry, defensive summary):\n"
            f"class: {self._dossier['class']}\n"
            f"how_it_works: {self._dossier['how_it_works']}\n"
            f"containment: {self._dossier['containment']}\n\n"
            f"LIVE TRAFFIC:\n{self._live_text[:4000]}\n\n"
            "Judge the live traffic using the dossier. Output only the JSON verdict."
        )
        raw = self._backend(prompt)
        self.result = raw
        return raw

    def wipe(self):
        self._dossier = None
        self._live_text = None
        self._backend = None
        self.result = None
        self.wiped = True

    def __exit__(self, exc_type, exc, tb):
        self.wipe()
        return False

    @property
    def dossier(self):
        if self.wiped:
            raise WipedError("dossier forgotten -- session wiped")
        return self._dossier
