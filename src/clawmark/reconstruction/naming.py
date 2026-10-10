"""Pack complete functions and their locals into cached, bounded naming jobs."""

import json
import re
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Callable, Dict, List

from clawmark.llm.analyzer import AIAnalyzer
from clawmark.llm.runtime import (
    PromptLimits,
    PromptTooLarge,
    RequestLedger,
    provider_failure_hint,
)
from clawmark.reconstruction.context import pack_context
from clawmark.reconstruction.store import ReconstructionStore, fingerprint
from clawmark.reconstruction.symbols import local_identifiers
from clawmark.reconstruction.writer import (
    RenameMap,
    _masked_c_syntax,
    filter_variable_renames,
)


NAMING_VERSION = 1


@dataclass(frozen=True)
class NamingLimits:
    batch_functions: int = 64
    output_tokens: int = 8000

    def __post_init__(self):
        if self.batch_functions < 1 or self.output_tokens < 1:
            raise ValueError("Naming batch and response limits must be positive")


def naming_variables(code: str) -> List[str]:
    """Only offer declared placeholders, never literals, globals, or members."""
    syntax = _masked_c_syntax(code)
    # C has separate namespaces for fields and labels. When one also shares a
    # local's spelling, leave it alone rather than infer lexical scope.
    other_names = set(re.findall(r"(?:\.|->|::)\s*([A-Za-z_]\w*)", syntax))
    other_names.update(re.findall(r"\bgoto\s+([A-Za-z_]\w*)", syntax))
    return sorted(
        name
        for name in local_identifiers(syntax) - other_names
        if AIAnalyzer._AUTO_VARIABLE_RE.fullmatch(name)
    )


def response_token_estimate(functions: List[Dict]) -> int:
    """Leave room for JSON and descriptive names; this is a sizing heuristic."""
    return 64 + sum(64 + 32 * len(item["variables"]) for item in functions)


class NamingPass:
    def __init__(
        self,
        *,
        store: ReconstructionStore,
        extraction_key: str,
        model_identity: Dict,
        prompt_limits: PromptLimits,
        naming_limits: NamingLimits,
        ledger: RequestLedger,
        analyzer: Callable[[], AIAnalyzer],
    ):
        self.store = store
        self.extraction_key = extraction_key
        self.model_identity = model_identity
        self.prompt_limits = prompt_limits
        self.limits = naming_limits
        self.ledger = ledger
        self.analyzer = analyzer
        self.notes: List[Dict] = []
        self.summary = {
            "eligible_functions": 0,
            "cached_functions": 0,
            "planned_batches": 0,
            "submitted_batches": 0,
            "submitted_functions": 0,
            "reviewed_functions": 0,
            "functions_renamed": 0,
            "variables_renamed": 0,
            "unprocessed_functions": 0,
            "oversized_functions": 0,
            "batch_function_limit": naming_limits.batch_functions,
            "response_token_limit": naming_limits.output_tokens,
        }

    def _candidate(
        self, name: str, body: Dict, names: RenameMap, info: Dict, variables: List[str]
    ) -> Dict:
        code = body["renamed_code"]
        records = self.store.context_records(self.extraction_key, name, [])
        # Keep short native reference context beside each complete body. This
        # makes cached decisions independent of batch membership and avoids
        # spending the entire request on a long caller's reference inventory.
        context = pack_context(
            {
                key: info[key]
                for key in ("architecture", "bits", "endianness", "format", "abi")
                if key in info
            },
            records,
            "",
            min(self.prompt_limits.context_bytes, 1536),
            self.prompt_limits.string_bytes,
        )
        return {
            "id": name,
            "name": names.function_renames[name],
            "rename_function": names.should_rename_function(name),
            "variables": variables,
            "code": code,
            "context": json.loads(context) if context else {},
        }

    def _key(self, item: Dict) -> str:
        return fingerprint(
            [
                NAMING_VERSION,
                {
                    key: value
                    for key, value in self.model_identity.items()
                    if key != "limits"
                },
                AIAnalyzer.RENAME_SYMBOLS_PROMPT,
                AIAnalyzer.RENAME_SYMBOLS_SCHEMA,
                item,
            ]
        )

    def _fits(self, functions: List[Dict]) -> bool:
        if (
            len(functions) > self.limits.batch_functions
            or response_token_estimate(functions) > self.limits.output_tokens
        ):
            return False
        try:
            self.prompt_limits.check(
                AIAnalyzer.symbol_naming_request(
                    functions, self.model_identity["model"], self.limits.output_tokens
                )
            )
        except PromptTooLarge:
            return False
        return True

    def _batches(self, candidates: List[Dict]) -> List[List[Dict]]:
        batches, batch = [], []
        for item in candidates:
            if batch and not self._fits([*batch, item]):
                batches.append(batch)
                batch = []
            if not self._fits([item]):
                self.summary["oversized_functions"] += 1
                self.notes.append(
                    {
                        "target": item["id"],
                        "status": "naming_skipped",
                        "reason": "complete function naming request exceeds prompt or response limit",
                    }
                )
                continue
            batch.append(item)
        if batch:
            batches.append(batch)
        return batches

    def _request(
        self, batches: List[List[Dict]], keys: Dict, results: Dict, workers: int
    ) -> None:
        if not batches or not self.ledger.can_schedule:
            return
        try:
            analyzer = self.analyzer()
        except Exception as error:
            self.notes.append(
                {"status": "naming_unavailable", "reason": type(error).__name__}
            )
            print(
                f"Naming provider unavailable ({type(error).__name__}); "
                "check AI_PROVIDER, AI_MODEL, and provider authentication."
            )
            return
        pending = iter(batches)
        with ThreadPoolExecutor(max_workers=workers) as executor:
            active = {}
            exhausted = False
            try:
                while active or not exhausted:
                    while (
                        not exhausted
                        and len(active) < workers
                        and self.ledger.can_schedule
                    ):
                        batch = next(pending, None)
                        if batch is None:
                            exhausted = True
                            break
                        future = executor.submit(
                            analyzer.rename_symbols_batch,
                            batch,
                            max_tokens=self.limits.output_tokens,
                            raise_errors=True,
                        )
                        active[future] = batch
                        self.summary["submitted_batches"] += 1
                        self.summary["submitted_functions"] += len(batch)
                        print(
                            f"Naming batch {self.summary['submitted_batches']}/"
                            f"{len(batches)}: {len(batch)} functions and "
                            f"{sum(len(item['variables']) for item in batch)} variables"
                        )
                    if not active:
                        break
                    finished, _ = wait(active, timeout=30, return_when=FIRST_COMPLETED)
                    if not finished:
                        print(
                            f"Naming in progress: {len(results)} functions reviewed; "
                            f"{len(active)} batches running"
                        )
                    for future in finished:
                        self._retain_response(future, active[future], keys, results)
                        del active[future]
            except KeyboardInterrupt:
                self.ledger.stop_scheduling("Interrupted during naming")
                print("Stopping naming; retaining responses from running batches.")
                for future in active:
                    future.cancel()  # Only requests which have not started.
                for future, batch in active.items():
                    if not future.cancelled():
                        self._retain_response(future, batch, keys, results)
                raise

    def _retain_response(
        self, future: Future, batch: List[Dict], keys: Dict, results: Dict
    ) -> None:
        try:
            response = future.result()
        except Exception as error:
            hint = provider_failure_hint(error)
            self.notes.append(
                {
                    "targets": [item["id"] for item in batch],
                    "status": "naming_unavailable",
                    "reason": type(error).__name__,
                    **({"hint": hint} if hint else {}),
                }
            )
            print(
                f"Naming batch failed ({type(error).__name__}); completed decisions retained"
            )
            if hint:
                print(hint)
            return
        for item in batch:
            identity = item["id"]
            if identity not in response:
                self.notes.append(
                    {
                        "target": identity,
                        "status": "naming_unavailable",
                        "reason": "provider omitted or returned an invalid naming result",
                    }
                )
                continue
            # Only the coordinator touches SQLite. Persist each validated
            # response even when an interruption prevents draft publication.
            self.store.put("symbol-names", keys[identity], response[identity])
            results[identity] = response[identity]
        self.summary["reviewed_functions"] = len(results)

    def run(
        self,
        bodies: Dict,
        names: RenameMap,
        extracted: Dict,
        order: List[str],
        workers: int,
        request_missing: bool = True,
    ) -> Dict:
        candidates, keys, results = [], {}, {}
        # Give the application startup body an early naming opportunity when
        # the budget is small. Keep dependency order stable for the remainder.
        order = sorted(
            order,
            key=lambda name: (
                bodies[name].get("native_role", {}).get("role")
                not in ("main", "wmain", "application_main")
            ),
        )
        reserved = names.reserved_identifiers
        for name in order:
            body = bodies[name]
            variables = [
                variable
                for variable in naming_variables(body["renamed_code"])
                if variable not in reserved
            ]
            if not names.should_rename_function(name) and not variables:
                continue
            item = self._candidate(
                name, body, names, extracted["binary_info"], variables
            )
            self.summary["eligible_functions"] += 1
            key = keys[name] = self._key(item)
            cached = self.store.get("symbol-names", key)
            if cached is None:
                candidates.append(item)
            else:
                results[name] = cached
                self.summary["cached_functions"] += 1

        batches = self._batches(candidates)
        self.summary["planned_batches"] = len(batches)
        if candidates and request_missing:
            print(
                f"Naming {len(candidates)} functions in {len(batches)} batches; "
                f"{self.summary['cached_functions']} cached decisions"
            )
        try:
            if request_missing:
                self._request(batches, keys, results, workers)
        finally:
            # Reviewed decisions can survive an interrupted invocation even
            # though no names were applied to its unpublished draft.
            self.summary["reviewed_functions"] = len(results)
            self.summary["unprocessed_functions"] = self.summary[
                "eligible_functions"
            ] - len(results)

        function_proposals = {
            name: results[name]["function_name"]
            for name in order
            if name in results and results[name]["function_name"] is not None
        }
        if function_proposals:
            # New function names must not shadow an existing local at a caller.
            names.reserve_identifiers(
                local
                for body in bodies.values()
                for local in local_identifiers(_masked_c_syntax(body["code"]))
            )
            for name, proposal in function_proposals.items():
                names.add_function_rename(name, proposal, renamed_by_ai=True)
            names.resolve_conflicts()
        for name, body in bodies.items():
            code = (
                names.apply_function_renames(names.apply_global_renames(body["code"]))
                if function_proposals
                else body["renamed_code"]
            )
            proposed = results.get(name, {}).get("variables", {})
            variables = filter_variable_renames(code, proposed) if proposed else {}
            names.add_variable_renames(name, variables)
            body["renamed_code"] = names.apply_variable_renames(code, name)
            self.summary["variables_renamed"] += len(variables)
        self.summary["functions_renamed"] = len(names.ai_function_renames)
        print(
            f"Naming applied: {self.summary['functions_renamed']} functions, "
            f"{self.summary['variables_renamed']} variables; "
            f"{self.summary['unprocessed_functions']} functions unprocessed"
        )
        if self.summary["unprocessed_functions"]:
            self.notes.append(
                {
                    "status": "naming_incomplete",
                    "functions": self.summary["unprocessed_functions"],
                    "reason": "request budget, provider availability, or complete-request limits; original names retained",
                }
            )
        return self.summary
