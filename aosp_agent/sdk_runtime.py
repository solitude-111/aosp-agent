"""Bounded, observable execution through the official Codex Python SDK.

The synchronous facade owns one AsyncCodex session and an event loop. It uses
the SDK's pinned app-server binary unless ``codex_path`` is explicitly supplied.
It never rewrites Codex configuration or authentication files. Call from a sync
worker when integrating into an application that already has an asyncio loop.
"""
from __future__ import annotations

import asyncio
import dataclasses
import importlib.metadata
import json
import os
import re
import time
import threading
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


class CodexRuntimeError(RuntimeError):
    def __init__(self, message: str, *, kind: str = "CODEX_ERROR", details: dict | None = None):
        super().__init__(message)
        self.kind = kind
        self.details = details or {}


def report_diagnostic(error, *, category="REPORT_SCHEMA", prefix=""):
    """Bounded feedback with a stable field address, never a copy of the schema."""
    path = prefix + ''.join('/' + str(part).replace('~', '~0').replace('/', '~1')
                            for part in getattr(error, 'absolute_path', ()))
    result = {"category": category, "path": path or "/",
              "message": getattr(error, 'message', str(error))[:1200]}
    if getattr(error, 'validator', None):
        result['constraint'] = error.validator
        properties = getattr(error, 'schema', {}).get('properties', {})
        instance = getattr(error, 'instance', None)
        fields = []
        if isinstance(instance, list) and error.validator in ('minItems', 'maxItems'):
            result['message'] = f'{error.validator}={error.validator_value}, received {len(instance)} items'
        if isinstance(instance, dict) and error.validator == 'additionalProperties':
            patterns = getattr(error, 'schema', {}).get('patternProperties', {})
            fields = [name for name in instance if name not in properties
                      and not any(re.search(pattern, name) for pattern in patterns)]
        elif isinstance(instance, dict) and error.validator == 'required':
            fields = [name for name in error.validator_value if name not in instance]
        if fields:
            result['fields'] = [path + '/' + name.replace('~', '~0').replace('/', '~1') for name in fields]
            if len(fields) == 1:
                result['path'] = result['fields'][0]
    if isinstance(error, json.JSONDecodeError):
        result.update(line=error.lineno, column=error.colno, offset=error.pos)
    return result


def charge_report_correction(*, phase, repository=""):
    """All transport and business report corrections share the case ledger."""
    from .execution_budget import ACTIVE_EXECUTION
    ledger = ACTIVE_EXECUTION.get()
    if ledger is not None:
        ledger.charge('report_corrections', phase=phase, repository=repository)


def _schema_allows_null(schema: Any) -> bool:
    if not isinstance(schema, dict):
        return False
    schema_type = schema.get("type")
    if schema_type == "null" or (isinstance(schema_type, list) and "null" in schema_type):
        return True
    if None in schema.get("enum", []):
        return True
    return any(_schema_allows_null(item) for item in schema.get("anyOf", []))


def _deepseek_strict_schema(schema: Any) -> Any:
    """Return a DeepSeek-compatible schema without changing business semantics."""
    if isinstance(schema, list):
        return [_deepseek_strict_schema(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    converted = {key: _deepseek_strict_schema(value) for key, value in schema.items()}
    properties = converted.get("properties")
    if not isinstance(properties, dict):
        return converted
    required = set(converted.get("required", []))
    for name, property_schema in properties.items():
        if name in required:
            continue
        if not _schema_allows_null(property_schema):
            properties[name] = {"anyOf": [{"type": "null"}, property_schema]}
        required.add(name)
    converted["required"] = sorted(required)
    return converted


def _remove_wire_only_nulls(value: Any, schema: Any) -> Any:
    """Remove nullable values that exist only to satisfy DeepSeek's wire schema."""
    if isinstance(value, list):
        item_schema = schema.get("items", {}) if isinstance(schema, dict) else {}
        return [_remove_wire_only_nulls(item, item_schema) for item in value]
    if not isinstance(value, dict) or not isinstance(schema, dict):
        return value
    properties = schema.get("properties", {})
    required = set(schema.get("required", []))
    cleaned = {}
    for name, item in value.items():
        property_schema = properties.get(name, {}) if isinstance(properties, dict) else {}
        if (name in properties and name not in required and item is None
                and not _schema_allows_null(property_schema)):
            continue
        cleaned[name] = _remove_wire_only_nulls(item, property_schema)
    return cleaned


def _unwrap_schema_envelope(output: Any, output_schema: Any) -> Any | None:
    """Return a model result accidentally nested in a JSON-Schema envelope."""
    if not isinstance(output, dict) or not isinstance(output_schema, dict):
        return None
    if output_schema.get("type") != "object" or set(output) != {
            "type", "additionalProperties", "properties"}:
        return None
    if (output.get("type") != "object"
            or output.get("additionalProperties") is not False
            or not isinstance(output.get("properties"), dict)):
        return None
    return output["properties"]


class CodexRuntime:
    """One Codex conversation with explicit sandbox changes and durable events.

    ``output`` is parsed and schema-validated JSON if output_schema is supplied;
    otherwise it is the final response text. When structured output is requested
    and the reply fails JSON parsing or schema validation, exactly one
    corrective re-ask is issued (same sandbox mode) before INVALID_OUTPUT is
    raised. Correction does not spend a migration attempt, but it does spend
    a model turn and shares the original call's deadline.
    Errors never become success results.
    Timeout closes the runtime; construct a new instance for a later attempt.
    Environment overrides are passed to the SDK, never written to disk or logged.

    ``model``, ``model_provider`` and ``reasoning_effort`` default to None,
    meaning "not specified": the SDK then falls back to the Codex config
    (~/.codex/config.toml), which is where the GLM backend (ZAI provider,
    e.g. glm-5.3 with model_reasoning_effort) is selected and authenticated.
    Pass them explicitly only to override the config for one run.
    """

    accounts_model_calls = True

    def __init__(self, events_path: Path, model: str | None = None,
                 model_provider: str | None = None, turn_timeout: float = 900,
                 codex_path: str | None = None, env: dict[str, str] | None = None,
                 reasoning_effort: str | None = None, read_scope=None,
                 timeout_retries: int | None = None):
        if turn_timeout <= 0:
            raise ValueError("turn_timeout must be positive")
        if timeout_retries is not None and (type(timeout_retries) is not int or timeout_retries < 0):
            raise ValueError("timeout_retries must be a nonnegative integer")
        self.events_path = Path(events_path).resolve()
        self.model = model
        self.model_provider = model_provider
        self.turn_timeout = float(turn_timeout)
        self.timeout_retries = (1 if turn_timeout >= 30 else 0) if timeout_retries is None else timeout_retries
        self.codex_path = codex_path
        self.reasoning_effort = reasoning_effort
        self.read_scope = read_scope
        self.env = dict(env or {})
        self._loop = None
        self._codex = None
        self._thread = None
        self._handle = None
        self._cwd = None
        self._raw_instructions = None
        self._turn_count = 0
        self._closed = False
        self._event_count = 0
        self._log_lock = threading.RLock()
        self._broker = None
        self._runtime_child = None
        # Business controllers with hash-bound local repair own parsed schema
        # errors. Other callers retain the existing single transport retry.
        self.defer_schema_errors = False
        self.report_repository = ""
        from .output_budget import find_budget
        self._output_budget = find_budget(self.events_path)
        self._output_error = None
        self._deepseek_schema_compat = (
            (self.model_provider or "").lower() == "deepseek"
            or (self.model or "").lower().startswith("deepseek-")
        )
        combined = {**os.environ, **self.env}
        self._secrets = tuple(value for name, value in combined.items()
                              if len(value) >= 8 and re.search(r"KEY|TOKEN|PASSWORD|SECRET|AUTH", name, re.I))

    def __enter__(self) -> "CodexRuntime":
        if self._loop is not None or self._closed:
            raise RuntimeError("CodexRuntime instances may only be entered once")
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("CodexRuntime is synchronous; call it from a worker thread")
        try:
            from openai_codex import AsyncCodex, ApprovalMode, CodexConfig, Sandbox
        except ImportError as exc:
            raise CodexRuntimeError(
                "Install aosp_agent/requirements-sdk.txt in the execution environment",
                kind="SDK_MISSING") from exc
        self._sandbox = Sandbox
        self._approval = ApprovalMode.deny_all
        overrides = ()
        if self.read_scope is not None:
            from .sandbox_scope import require_profile_protocol
            require_profile_protocol(self.codex_path)
            overrides = self.read_scope.config_overrides()
        self._loop = asyncio.new_event_loop()
        self._codex = AsyncCodex(CodexConfig(codex_bin=self.codex_path, env=self.env or None,
                                           client_name="aosp_backport_agent", config_overrides=overrides))
        if self.read_scope is not None:
            self._broker = self._make_broker()
            if self._broker is not None:
                sync = getattr(getattr(self._codex, '_client', None), '_sync', None)
                if sync is None or not hasattr(sync, '_approval_handler'):
                    self.close()
                    raise CodexRuntimeError('SDK lacks the controller tool callback', kind='MODEL_SCOPE_UNAVAILABLE')
                sync._approval_handler = self._broker.handle
        self._log("runtime_start", model=self.model, model_provider=self.model_provider,
                  sdk_version=importlib.metadata.version("openai-codex"),
                  codex_bin=self.codex_path or "sdk-pinned", turn_timeout=self.turn_timeout)
        try:
            self._call(self._codex.__aenter__(), timeout=min(30, self.turn_timeout))
            from .runtime_children import RuntimeChild
            process = getattr(getattr(getattr(self._codex, '_client', None), '_sync', None), '_proc', None)
            self._runtime_child = RuntimeChild(self.events_path, process)
            self._log("runtime_ready", metadata=_plain(self._codex.metadata))
        except BaseException:
            self.close()
            raise
        return self

    def _make_broker(self):
        from .tool_broker import ToolBroker
        # The broker fallback inherits the case ledger without activating the
        # paused investigation clock; tools, bytes and case time remain shared.
        return ToolBroker(self.read_scope, self._log, seconds=self.turn_timeout * 48)

    def recovery_child(self):
        return self._runtime_child.reference() if self._runtime_child is not None else None

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def start(self, cwd: Path | str, instructions: str) -> str:
        self._require_open()
        if self._thread is not None:
            raise RuntimeError("This runtime already has a conversation")
        self._cwd = Path(cwd).resolve()
        if not self._cwd.is_dir():
            raise ValueError("cwd must be an existing directory")
        self._raw_instructions = instructions
        if self._broker is not None:
            instructions += self._broker.instructions()
        kwargs = dict(cwd=str(self._cwd), base_instructions=instructions,
                      sandbox=self._sandbox.read_only, approval_mode=self._approval,
                      ephemeral=True)
        if self.model:
            kwargs["model"] = self.model
        if self.model_provider:
            kwargs["model_provider"] = self.model_provider
        if self.read_scope is None:
            self._thread = self._call(self._codex.thread_start(**kwargs), timeout=min(30, self.turn_timeout))
        else:
            from .sandbox_scope import start_scoped_thread
            self._thread = self._call(start_scoped_thread(self._codex, self.read_scope,
                cwd=self._cwd, instructions=instructions, model=self.model, model_provider=self.model_provider,
                dynamic_tools=self._broker.tools if self._broker is not None else None),
                timeout=min(30, self.turn_timeout))
            self._log('model_scope', scope=self.read_scope.data(),
                      read_profile=self.read_scope.profile(True), edit_profile=self.read_scope.profile(False))
        self._log("thread_started", thread_id=self._thread.id, cwd=str(self._cwd),
                  sandbox="read_only", approval_mode="deny_all",
                  permissions=self.read_scope.profile(True) if self.read_scope else None)
        self._require_open()
        return self._thread.id

    def _restart_after_timeout(self) -> None:
        cwd, instructions = self._cwd, self._raw_instructions
        if cwd is None or instructions is None:
            raise RuntimeError("cannot restart runtime before start()")
        self.close()
        self._closed = False
        self._loop = None
        self._codex = None
        self._thread = None
        self._handle = None
        self._broker = None
        self._runtime_child = None
        self.__enter__()
        self.start(cwd, instructions)

    def run(self, prompt: str, read_only: bool = True,
            output_schema: dict[str, Any] | None = None) -> dict[str, Any]:
        self._require_open()
        if self._thread is None:
            raise RuntimeError("start(cwd, instructions) must be called before run")
        validator = None
        if output_schema is not None:
            try:
                from jsonschema.validators import validator_for
            except ImportError as exc:
                raise CodexRuntimeError("Install aosp_agent/requirements-sdk.txt", kind="SDK_MISSING") from exc
            validator_class = validator_for(output_schema)
            validator_class.check_schema(output_schema)
            validator = validator_class(output_schema)
        wire_schema = (_deepseek_strict_schema(output_schema)
                       if self._deepseek_schema_compat and output_schema is not None
                       else output_schema)
        retries_left = self.timeout_retries if read_only and self._turn_count == 0 else 0
        started = time.monotonic()
        while True:
            attempt_started = time.monotonic()
            self._log("turn_requested", thread_id=self._thread.id, prompt=prompt,
                      sandbox="read_only" if read_only else "workspace_write",
                      permissions=self.read_scope.profile(read_only) if self.read_scope else None,
                      output_schema=wire_schema)
            if self._deepseek_schema_compat and output_schema is not None:
                self._log("deepseek_schema_compat", original_required=output_schema.get("required", []),
                          wire_required=wire_schema.get("required", []))
            try:
                result = self._call(self._consume(prompt, read_only, wire_schema),
                                    timeout=self.turn_timeout)
                break
            except CodexRuntimeError as exc:
                if exc.kind != "TIMEOUT" or retries_left <= 0:
                    raise
                from .execution_budget import ACTIVE_EXECUTION
                execution = ACTIVE_EXECUTION.get()
                if execution is not None and execution.remaining_seconds() < self.turn_timeout:
                    raise
                from .retrieval import ACTIVE_BUDGET
                budget = ACTIVE_BUDGET.get()
                if budget is not None and budget.exclusion_review and budget.remaining() < self.turn_timeout:
                    raise
                retries_left -= 1
                self._log("turn_timeout_retry", remaining_retries=retries_left, turn_timeout=self.turn_timeout)
                self._restart_after_timeout()
        self._turn_count += 1
        output, failure = self._validated_output(result, output_schema, validator)
        if failure is not None:
            if self.defer_schema_errors and result.get('output_diagnostic', {}).get('category') == 'REPORT_SCHEMA':
                self._log('output_validation_rejected', diagnostic=result['output_diagnostic'],
                          final_response=result.get('final_response', ''))
                raise CodexRuntimeError('Structured report requires local field correction: ' + failure,
                                        kind='INVALID_OUTPUT', details=result)
            # One corrective re-ask: a malformed structured reply is a
            # transport-level defect (e.g. a closing-brace slip), not a
            # reasoned answer. It shares the call deadline and total model
            # budget; it does not reset either. Second failure is terminal.
            self._log("output_retry", thread_id=self._thread.id, error=failure)
            charge_report_correction(phase='report_format', repository=self.report_repository)
            correction = ("Your previous reply failed machine parsing/validation:\n"
                          + failure
                          + "\nReturn the complete corrected reply now. Match the requested "
                            "JSON schema exactly: one JSON object only, valid syntax, no Markdown "
                            "fences, no commentary, no trailing characters.")
            result = self._call(self._consume(correction, read_only, wire_schema),
                                timeout=max(0, self.turn_timeout - (time.monotonic() - attempt_started)))
            output, failure = self._validated_output(result, output_schema, validator)
            if failure is not None:
                error = CodexRuntimeError("Codex output does not satisfy the requested JSON schema: "
                                          + failure, kind="INVALID_OUTPUT", details=result)
                self._log("runtime_error", kind=error.kind, message=str(error))
                raise error
            result["corrected_after"] = True
        result.update(output=output, elapsed_seconds=round(time.monotonic() - started, 3),
                      events_path=str(self.events_path))
        self._log("turn_result", **result)
        self._require_open()
        return result

    def _validated_output(self, result: dict[str, Any], output_schema, validator):
        """Return (parsed_output, None) on success or (None, compact_error)."""
        if output_schema is None:
            return result["final_response"], None
        text = result["final_response"]
        try:
            output = json.loads(text)
        except ValueError as exc:
            error_text = f"{type(exc).__name__}: {exc}"[:500]
            result['output_diagnostic'] = report_diagnostic(exc, category='JSON_SYNTAX')
            # Deterministic repair for the known GLM slip (misordered trailing
            # closers, e.g. '"}]}' instead of '"]}' ); anything structurally
            # broken mid-body or truncated is left for the corrective re-ask.
            repaired = _repair_json_tail(text)
            output = None
            if repaired is not None:
                try:
                    output = json.loads(repaired)
                except ValueError:
                    output = None
                else:
                    self._log("output_json_repaired", thread_id=self._thread.id,
                              original_tail=text[-40:], repaired_tail=repaired[-16:])
                    result["json_repaired"] = True
            if output is None:
                # Trailing-content recovery: models sometimes append prose or
                # a second document after one complete JSON value. Take the
                # first complete value — but if the dropped remainder is
                # itself a complete JSON document it may be the model's
                # corrected answer, so decline and let the corrective re-ask
                # resolve it. The schema validator still gates every value.
                try:
                    candidate, end = json.JSONDecoder().raw_decode(text.lstrip())
                except ValueError:
                    candidate = None
                remainder = text.lstrip()[end:].lstrip() if candidate is not None else ""
                second = None
                if remainder:
                    try:
                        second, _ = json.JSONDecoder().raw_decode(remainder)
                    except ValueError:
                        second = None
                if isinstance(candidate, dict) and second is None:
                    output = candidate
                    self._log("output_json_prefix_recovered", thread_id=self._thread.id,
                              trailing_bytes=len(text.lstrip()) - end,
                              trailing_excerpt=text.lstrip()[end:end + 80])
                    result["json_prefix_recovered"] = True
            if output is None:
                return None, error_text
        if self._deepseek_schema_compat and output_schema is not None:
            output = _remove_wire_only_nulls(output, output_schema)
        result.pop('output_diagnostic', None)
        if validator is not None:
            try:
                validator.validate(output)
            except Exception as exc:
                unwrapped = _unwrap_schema_envelope(output, output_schema)
                if unwrapped is None:
                    result['parsed_output'] = output
                    result['output_diagnostic'] = report_diagnostic(exc)
                    return None, json.dumps(result['output_diagnostic'], ensure_ascii=False)
                try:
                    validator.validate(unwrapped)
                except Exception as inner:
                    result['parsed_output'] = output
                    result['output_diagnostic'] = report_diagnostic(inner)
                    return None, json.dumps(result['output_diagnostic'], ensure_ascii=False)
                self._log("output_schema_envelope_unwrapped", thread_id=self._thread.id)
                result["schema_envelope_unwrapped"] = True
                output = unwrapped
        return output, None


    async def _consume(self, prompt: str, read_only: bool, output_schema) -> dict[str, Any]:
        from contextlib import nullcontext
        from .execution_budget import ACTIVE_EXECUTION, MODEL_CONTEXT
        from .retrieval import ACTIVE_MODEL_BUDGET
        limit = ACTIVE_MODEL_BUDGET.get()
        if limit is not None:
            limit.claim(read_only=read_only)
        ledger = ACTIVE_EXECUTION.get()
        if ledger is not None and limit is None:
            ledger.admit_model(read_only=read_only, **MODEL_CONTEXT.get())
        operation = (ledger.operation('model', timeout=self.turn_timeout, **MODEL_CONTEXT.get())
                     if ledger is not None else nullcontext())
        with operation:
            return await self._consume_stream(prompt, read_only, output_schema)

    async def _consume_stream(self, prompt: str, read_only: bool, output_schema) -> dict[str, Any]:
        self._output_guard()
        from .retrieval import ACTIVE_BUDGET
        turn_options: dict[str, Any] = {}
        if self.model:
            turn_options["model"] = self.model
        if self.reasoning_effort:
            turn_options["effort"] = self.reasoning_effort
        if self._broker is not None:
            self._broker.begin(self._thread.id, self._cwd, read_only, self.turn_timeout, ACTIVE_BUDGET.get())
        try:
            if self.read_scope is None:
                self._handle = await self._thread.turn(
                    prompt, cwd=str(self._cwd), approval_mode=self._approval,
                    sandbox=self._sandbox.read_only if read_only else self._sandbox.workspace_write,
                    output_schema=output_schema, **turn_options)
            else:
                from .sandbox_scope import scoped_turn
                self._handle = await scoped_turn(self._codex, self._thread, self.read_scope, prompt,
                    cwd=self._cwd, read_only=read_only, output_schema=output_schema, **turn_options)
            if self._broker is not None:
                self._broker.bind_turn(self._handle.id)
        except BaseException:
            if self._broker is not None: self._broker.end()
            raise
        self._log("turn_started", thread_id=self._thread.id, turn_id=self._handle.id)
        items, usage, completed = [], None, None
        counted_tools = set()
        try:
            self._output_guard()
            async for notification in self._handle.stream():
                method = notification.method
                # The completed item carries the assembled text.
                if method not in ('item/reasoning/textDelta', 'item/agentMessage/delta'):
                    payload = _plain(notification.payload)
                    self._log("sdk_notification", method=method, payload=payload)
                self._output_guard()
                if self._broker is not None and self._broker.failure is not None:
                    raise self._broker.failure
                if method == 'item/started':
                    item = payload.get('item', {})
                    budget = ACTIVE_BUDGET.get()
                    if self._broker is not None and item.get('type') in ('commandExecution', 'mcpToolCall', 'webSearch', 'fileChange'):
                        raise CodexRuntimeError('unexpected native tool bypassed controller broker', kind='NATIVE_TOOL_BYPASS')
                    if self._broker is None and budget is not None and item.get('type') in ('commandExecution', 'mcpToolCall', 'dynamicToolCall', 'webSearch', 'fileChange'):
                        identity = item.get('id')
                        if identity is None or identity not in counted_tools:
                            budget.command_timeout(self.turn_timeout)
                            counted_tools.add(identity)
                if method == "item/completed":
                    items.append(payload["item"])
                elif method == "thread/tokenUsage/updated":
                    usage = payload.get("token_usage", payload.get("tokenUsage"))
                elif method == "turn/completed":
                    completed = payload["turn"]
        finally:
            if self._broker is not None:
                try:
                    self._broker.end()
                except Exception as exc:
                    raise CodexRuntimeError('Controller tool callback cleanup unverified', kind='BACKGROUND_CLEANUP_FAILED') from exc
            if self.read_scope is not None:
                # A read-only policy on the *next* turn cannot revoke write
                # permissions from old exec sessions. Drain registered terminal
                # processes before the controller inspects/exports this result,
                # including malformed replies, stream errors and cancellation.
                from .sandbox_scope import clean_background_terminals
                try:
                    await asyncio.wait_for(clean_background_terminals(self._codex, self._thread), 5)
                    self._log('background_terminals_cleaned', thread_id=self._thread.id)
                except Exception as exc:
                    raise CodexRuntimeError('Cannot confirm background terminal cleanup',
                                            kind='BACKGROUND_CLEANUP_FAILED') from exc
        handle_id = self._handle.id
        self._handle = None
        if completed is None:
            raise CodexRuntimeError("SDK stream ended without turn/completed", kind="INCOMPLETE_TURN")
        status = completed.get("status")
        final = _final_response(items)
        result = dict(thread_id=self._thread.id, turn_id=handle_id, status=status,
                      final_response=final, usage=usage, items=items)
        if status != "completed":
            details = completed.get("error") or {}
            message = details.get("message") or f"Codex turn ended with status {status}"
            raise CodexRuntimeError(self._redact(message), kind=_error_kind(message, status), details=result)
        if not final:
            raise CodexRuntimeError("Completed turn has no final response", kind="EMPTY_OUTPUT", details=result)
        return result

    def _call(self, coroutine, *, timeout: float):
        from .retrieval import ACTIVE_BUDGET, BudgetExceeded
        from .output_budget import OutputBudgetUnavailable
        from .lifecycle import RecoveryBlocked
        task = waiter = None
        try:
            try:
                self._output_guard()
            except BaseException:
                coroutine.close()
                raise
            budget = ACTIVE_BUDGET.get()
            from .execution_budget import ACTIVE_EXECUTION
            execution = ACTIVE_EXECUTION.get()
            if execution is not None:
                try:
                    timeout = min(timeout, execution.remaining_seconds())
                except (BudgetExceeded, RecoveryBlocked):
                    coroutine.close()
                    raise
            if budget is not None:
                try:
                    timeout = min(timeout, budget.remaining())
                except (BudgetExceeded, RecoveryBlocked):
                    coroutine.close()
                    raise
            task = self._loop.create_task(coroutine)
            waiter = self._loop.create_task(asyncio.wait_for(task, timeout))
            return self._loop.run_until_complete(waiter)
        except KeyboardInterrupt as exc:
            # A signal interrupts run_until_complete, not its asynchronous task.
            # Drain cancellation while that task still owns its ContextVars so
            # model-operation/broker finally blocks persist their settlements.
            pending = {item for item in (task, waiter) if item is not None and not item.done()}
            draining = set(pending)
            cleanup_errors = []
            # wait_for propagates its cancellation to the inner task. Sending
            # both cancellations can interrupt the inner task's async finally.
            if waiter in pending:
                waiter.cancel()
            elif task in pending:
                task.cancel()
            if task is None:
                coroutine.close()
            if pending:
                try:
                    _, pending = self._loop.run_until_complete(asyncio.wait(pending, timeout=5))
                except Exception as cleanup_error:
                    cleanup_errors.append(cleanup_error)
            for item in draining:
                if item.done() and not item.cancelled() and item.exception() is not None:
                    cleanup_errors.append(item.exception())
            try:
                self.close()
            except Exception as cleanup_error:
                cleanup_errors.append(cleanup_error)
            if pending or cleanup_errors:
                blocked = RecoveryBlocked('Cancelled runtime task cleanup unverified')
                blocked.kind = 'BACKGROUND_CLEANUP_FAILED'
                raise blocked from (cleanup_errors[0] if cleanup_errors else exc)
            raise
        except OutputBudgetUnavailable:
            self.close()
            raise
        except RecoveryBlocked:
            self.close()
            raise
        except BudgetExceeded as exc:
            self._log('runtime_error', kind='BUDGET_EXHAUSTED', message=str(exc))
            self.close()
            raise
        except asyncio.TimeoutError as exc:
            try:
                if budget is not None:
                    budget.remaining()
                elif execution is not None:
                    execution.remaining_seconds()
            except BudgetExceeded as exhausted:
                self._log("runtime_error", kind=getattr(exhausted, 'kind', 'BUDGET_EXHAUSTED'),
                          message=str(exhausted))
                raise exhausted from exc
            else:
                self._log("runtime_error", kind="TIMEOUT", message=f"Operation exceeded {timeout} seconds")
            finally:
                self.close()
            raise CodexRuntimeError(f"Codex operation exceeded {timeout} seconds", kind="TIMEOUT") from exc
        except CodexRuntimeError as exc:
            self._log("runtime_error", kind=exc.kind, message=str(exc), details=exc.details)
            if exc.kind in ('BACKGROUND_CLEANUP_FAILED', 'NATIVE_TOOL_BYPASS'):
                self.close()
            raise
        except Exception as exc:
            message = self._redact(str(exc))
            kind = getattr(exc, 'kind', None) or _error_kind(message)
            self._log("runtime_error", kind=kind, message=message, error_type=type(exc).__name__)
            raise CodexRuntimeError(message, kind=kind) from exc

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        broker_error = None
        if self._broker is not None:
            try:
                self._broker.close()
            except Exception as exc:
                broker_error = exc
        client = getattr(self._codex, '_client', None)
        process = getattr(getattr(client, '_sync', None), '_proc', None)
        if self._loop is not None:
            try:
                if self._handle is not None:
                    try:
                        self._loop.run_until_complete(asyncio.wait_for(self._handle.interrupt(), 5))
                        self._log("turn_interrupt_requested", turn_id=self._handle.id)
                    except Exception as exc:
                        self._log("interrupt_error", message=str(exc))
                if self._codex is not None:
                    self._loop.run_until_complete(asyncio.wait_for(self._codex.close(), 5))
            except Exception as exc:
                self._log("close_error", message=str(exc))
            finally:
                # SDK 0.154 terminates/drains its child but leaves the two read
                # pipe objects open. Close them only after confirmed child exit.
                if process is not None and process.poll() is not None:
                    for stream in (process.stdout, process.stderr):
                        if stream is not None:
                            stream.close()
                self._loop.close()
                self._log("runtime_closed")
        if self._runtime_child is not None:
            try:
                state = self._runtime_child.finish()
            except Exception as exc:
                raise CodexRuntimeError('Runtime child cleanup receipt unavailable', kind='BACKGROUND_CLEANUP_FAILED') from exc
            if process is not None and state not in ('EXITED', 'EXITED_ID_REUSED'):
                raise CodexRuntimeError('Runtime child exit is unverified', kind='BACKGROUND_CLEANUP_FAILED')
        if broker_error is not None:
            raise CodexRuntimeError('Controller callback cleanup unverified', kind='BACKGROUND_CLEANUP_FAILED') from broker_error

    def _require_open(self):
        if self._closed or self._loop is None or self._codex is None:
            raise RuntimeError("Use CodexRuntime inside a with statement")
        from .output_budget import OutputBudgetUnavailable
        try:
            self._output_guard()
        except OutputBudgetUnavailable:
            self.close()
            raise

    def _output_guard(self):
        if self._output_error is not None:
            raise self._output_error
        if self._output_budget is not None:
            self._output_budget.check()

    def _redact(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "[REDACTED]")
        text = re.sub(r"\bsk-[A-Za-z0-9_-]{12,}", "[REDACTED]", text)
        text = re.sub(r"(?i)Bearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [REDACTED]", text)
        return text

    def _log(self, event: str, **data) -> None:
        with self._log_lock:
            self._append_log(event, **data)

    def _append_log(self, event: str, **data) -> None:
        # Exhaustion must not throw out of cleanup callbacks or mask a
        # restoration error. Main-thread gates stop further model work.
        if self._output_error is not None:
            return
        self._event_count += 1
        entry = dict(sequence=self._event_count, timestamp=datetime.now(timezone.utc).isoformat(),
                     event=event, **data)
        encoded = self._redact(json.dumps(_plain(entry), ensure_ascii=False))
        from .output_budget import write_text, OutputBudgetUnavailable
        try:
            write_text(self.events_path, encoded + '\n', append=True, budget=self._output_budget)
        except (OutputBudgetUnavailable, OSError) as exc:
            if isinstance(exc, OSError):
                exc = OutputBudgetUnavailable('runtime event output is unavailable')
            self._output_error = exc
            if self._broker is not None:
                self._broker.failure = exc
                self._broker.cancelled.set()


def _repair_json_tail(text: str) -> str | None:
    """Rewrite a misordered closing run at the very end of a JSON document.

    Observed GLM behaviour: a structurally complete body followed by a wrong
    tail such as '"}]}' where '"]}' belongs. The repair recomputes the
    canonical closers from the body's bracket stack and only applies when
    the body is perfectly balanced outside strings and ends inside no
    string — so truncated or mid-body-broken documents are never touched.
    Returns the repaired text or None when the slip is not this pattern.
    """
    stripped = text.rstrip()
    index = len(stripped)
    while index > 0 and stripped[index - 1] in "}]":
        index -= 1
    body, closers = stripped[:index], stripped[index:]
    if not body or not closers or not body.endswith('"'):
        return None
    stack: list[str] = []
    in_string = False
    escaped = False
    for char in body:
        if escaped:
            escaped = False
            continue
        if in_string:
            if char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "{[":
            stack.append(char)
        elif char == "}":
            if not stack or stack[-1] != "{":
                return None
            stack.pop()
        elif char == "]":
            if not stack or stack[-1] != "[":
                return None
            stack.pop()
        # every other character outside strings is structurally inert
    if in_string or not stack:
        return None
    return body + "".join("}" if item == "{" else "]" for item in reversed(stack))


def _plain(value):
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, Enum):
        return value.value
    if dataclasses.is_dataclass(value):
        return {field.name: _plain(getattr(value, field.name)) for field in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    return value


def _final_response(items):
    fallback = ""
    for item in reversed(items):
        if item.get("type") != "agentMessage":
            continue
        if item.get("phase") == "final_answer":
            return item.get("text", "")
        if item.get("phase") is None and not fallback:
            fallback = item.get("text", "")
    return fallback


def _error_kind(message: str, status: str | None = None) -> str:
    lower = message.lower()
    if re.search(r'\b402\b', message) or 'insufficient balance' in lower or 'payment required' in lower:
        return 'QUOTA_EXHAUSTED'
    if re.search(r"\b(401|403)\b", message) or any(word in lower for word in ("unauthorized", "authentication", "not logged in")):
        return "AUTH_REQUIRED"
    if status == "interrupted":
        return "INTERRUPTED"
    if any(word in lower for word in ("model_not_found", "model not found", "unsupported model")):
        return "MODEL_UNAVAILABLE"
    return "CODEX_ERROR"
