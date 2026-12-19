#include "extension-api.h"
#include "host-call.h"
#include "string-snapshot.h"

#include <js/CompilationAndEvaluation.h>
#include <js/CompileOptions.h>
#include <js/SourceText.h>
#include <js/StableStringChars.h>

#include <utility>

namespace rama::js_engine::script_evaluator {
namespace {

bool last_evaluation_failed_during_parse = false;

bool evaluate_script(JSContext *cx, unsigned argc, JS::Value *vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  last_evaluation_failed_during_parse = false;

  if (args.length() != 1 || !args[0].isString()) {
    JS_ReportErrorASCII(
        cx, "Rama script evaluation expects exactly one source argument");
    return false;
  }

  // initTwoByte owns or stabilizes the decoded characters across GC.
  // SourceText borrows the explicit length (including embedded NULs).
  // Compile consumes that borrow synchronously. Reverse destruction order
  // keeps chars alive through source destruction on every exit path.
  JS::AutoStableStringChars chars(cx);
  JS::SourceText<char16_t> source;
  if (!chars.initTwoByte(cx, args[0].toString()) ||
      !source.init(cx, chars.twoByteChars(), chars.length(),
                   JS::SourceOwnership::Borrowed)) {
    return false;
  }

  JS::CompileOptions options(cx);
  options.setFileAndLine("<rama-js>", 1);
  options.setForceFullParse();

  JS::RootedScript script(cx, JS::Compile(cx, options, source));
  if (!script) {
    last_evaluation_failed_during_parse = true;
    return false;
  }

  return JS_ExecuteScript(cx, script, args.rval());
}

bool take_parse_failure(JSContext *cx, unsigned argc, JS::Value *vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  if (args.length() != 0) {
    JS_ReportErrorASCII(cx, "Rama parse-failure query expects no arguments");
    return false;
  }

  args.rval().setBoolean(
      std::exchange(last_evaluation_failed_during_parse, false));
  return true;
}

} // namespace

bool install(api::Engine *engine) {
  return JS_DefineFunction(engine->cx(), engine->global(),
                           "__rama_configure_codec__",
                           rama::snapshot::configure, 8, 0) &&
         JS_DefineFunction(engine->cx(), engine->global(),
                           "__rama_invoke_encoded__",
                           rama::host_call::invoke_encoded, 4, 0) &&
         JS_DefineFunction(engine->cx(), engine->global(), "__rama_bind_host__",
                           rama::host_call::bind, 3, 0) &&
         JS_DefineFunction(engine->cx(), engine->global(),
                           "__rama_string_snapshot__", string_snapshot, 3, 0) &&
         JS_DefineFunction(engine->cx(), engine->global(),
                           "__rama_evaluate_script__", evaluate_script, 1, 0) &&
         JS_DefineFunction(engine->cx(), engine->global(),
                           "__rama_take_parse_failure__", take_parse_failure, 0,
                           0);
}

} // namespace rama::js_engine::script_evaluator
