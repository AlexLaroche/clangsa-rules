// raptor.IndexGuardOffByOne: a condition that rejects an index with `>` (or
// accepts it with `<=`) against a length, and then, in the same condition,
// reads the element at that index:
//
//   if (offset > value.size || value.data[offset] != '\0') return FALSE;
//   if (i <= n && v[i] > 0) ...
//
// i == len passes the guard, so p[len] is read one element past the end
// (CWE-193 -> CWE-125). GLib CVE-2026-58010 (gvs_tuple_is_normal, fixed by
// using `>=`); Smatch's index_overflow reports this class.
//
// The guard and the read are operands of the same `||` chain (`I > N`,
// `N < I`) or `&&` chain (`I <= N`, `N >= I`), the guard first; the read is
// `P[I]` or `*(P + I)` with I exactly the compared variable or field.
// Not reported: N of the form `X - k` (already the last valid index); a
// constant N, unless P is an array whose declared size is at most N; N that
// is a strlen() result (the terminator s[len] is readable); comparisons
// inside macro expansions.
#include "BufHelpers.h"
#include "MemFlow.h"
#include "Registry.h"
#include "clang/AST/ParentMap.h"
#include "clang/StaticAnalyzer/Core/Checker.h"

using namespace clang;
using namespace ento;
using namespace raptor::buf;

namespace {

std::string key(const Expr *E) {
  E = ign(E);
  if (!isa_and_nonnull<DeclRefExpr>(E) && !isa_and_nonnull<MemberExpr>(E))
    return "";
  return raptor_mem::keyOf(E);
}

bool isStrlen(const Expr *E) {
  const auto *CE = dyn_cast_or_null<CallExpr>(ign(E));
  if (!CE)
    return false;
  StringRef N = raptor::calleeName(CE);
  N.consume_front("__builtin_");
  return raptor::isOneOf(N, {"strlen", "wcslen", "strnlen", "wcsnlen"});
}

// Operands of the `Op` chain rooted at E, left to right.
void flatten(const Expr *E, BinaryOperatorKind Op, std::vector<const Expr *> &Out) {
  const auto *BO = dyn_cast<BinaryOperator>(E->IgnoreParens());
  if (BO && BO->getOpcode() == Op) {
    flatten(BO->getLHS(), Op, Out);
    flatten(BO->getRHS(), Op, Out);
    return;
  }
  Out.push_back(E);
}

class IndexGuardOffByOneChecker : public Checker<check::ASTCodeBody> {
public:
  void checkASTCodeBody(const Decl *D, AnalysisManager &Mgr, BugReporter &BR) const {
    const Stmt *Body = D->getBody();
    if (!Body)
      return;
    ASTContext &Ctx = Mgr.getASTContext();
    ParentMap PM(const_cast<Stmt *>(Body));

    // variables assigned from strlen() anywhere in the function
    std::set<std::string> StrlenVars;
    forEach<VarDecl>(Body, [&](const VarDecl *V) {
      if (isStrlen(V->getInit()))
        StrlenVars.insert(V->getNameAsString());
    });
    forEach<BinaryOperator>(Body, [&](const BinaryOperator *BO) {
      if (BO->getOpcode() == BO_Assign && isStrlen(BO->getRHS()))
        if (std::string K = key(BO->getLHS()); !K.empty())
          StrlenVars.insert(K);
    });

    forEach<BinaryOperator>(Body, [&](const BinaryOperator *Top) {
      if (!Top->isLogicalOp())
        return;
      BinaryOperatorKind Op = Top->getOpcode();
      // only the root of a chain
      if (const auto *P = dyn_cast_or_null<BinaryOperator>(
              PM.getParentIgnoreParens(const_cast<BinaryOperator *>(Top)));
          P && P->getOpcode() == Op)
        return;
      std::vector<const Expr *> Ops;
      flatten(Top, Op, Ops);
      for (size_t K = 0; K + 1 < Ops.size(); ++K) {
        const auto *C = dyn_cast<BinaryOperator>(ign(Ops[K]));
        if (!C || !C->isRelationalOp() || C->getBeginLoc().isMacroID())
          continue;
        const Expr *I, *N;
        BinaryOperatorKind O = C->getOpcode();
        if (Op == BO_LOr && O == BO_GT) { I = C->getLHS(); N = C->getRHS(); }
        else if (Op == BO_LOr && O == BO_LT) { I = C->getRHS(); N = C->getLHS(); }
        else if (Op == BO_LAnd && O == BO_LE) { I = C->getLHS(); N = C->getRHS(); }
        else if (Op == BO_LAnd && O == BO_GE) { I = C->getRHS(); N = C->getLHS(); }
        else continue;
        std::string IK = key(I);
        if (IK.empty() || intValue(I, Ctx))
          continue;
        const Expr *NN = ign(N);
        if (const auto *Sub = dyn_cast<BinaryOperator>(NN);
            Sub && Sub->getOpcode() == BO_Sub && intValue(Sub->getRHS(), Ctx))
          continue;
        if (isStrlen(NN) || StrlenVars.count(key(NN)))
          continue;
        std::optional<llvm::APSInt> NV = intValue(NN, Ctx);

        // the read P[I] / *(P + I) in a later operand
        const Expr *Read = nullptr, *Base = nullptr;
        for (size_t J = K + 1; J < Ops.size() && !Read; ++J) {
          forEach<Expr>(Ops[J], [&](const Expr *E) {
            if (Read)
              return;
            if (const auto *AS = dyn_cast<ArraySubscriptExpr>(E)) {
              if (key(AS->getIdx()) == IK && ign(AS->getIdx()) && !intValue(AS->getIdx(), Ctx)) {
                Read = AS;
                Base = AS->getBase();
              }
            } else if (const auto *U = dyn_cast<UnaryOperator>(E);
                       U && U->getOpcode() == UO_Deref) {
              const auto *Add = dyn_cast<BinaryOperator>(ign(U->getSubExpr()));
              if (Add && Add->getOpcode() == BO_Add && Add->getType()->isPointerType()) {
                const Expr *L = Add->getLHS(), *R = Add->getRHS();
                if (key(R) == IK) { Read = U; Base = L; }
                else if (key(L) == IK) { Read = U; Base = R; }
              }
            }
          });
        }
        if (!Read)
          continue;
        if (NV) {
          // a constant bound is only wrong when it reaches the array's size
          const auto *AT = Ctx.getAsConstantArrayType(
              Base->IgnoreParenImpCasts()->getType());
          if (!AT || NV->isNegative() ||
              NV->getZExtValue() < AT->getSize().getZExtValue())
            continue;
        }
        std::string NS = raptor::oneLine(
            Lexer::getSourceText(CharSourceRange::getTokenRange(N->getSourceRange()),
                                 Ctx.getSourceManager(), Ctx.getLangOpts()));
        std::string Fix = Op == BO_LOr ? "'" + IK + " >= " + NS + "'" : "'" + IK + " < " + NS + "'";
        raptor::reportAt(BR, this, "Index guard lets the length through",
                         "'" + IK + "' equal to '" + NS + "' passes this check, and the same "
                         "condition then reads the element at '" + IK + "', one past the end "
                         "(CWE-193). Use " + Fix,
                         C, Mgr.getAnalysisDeclContext(D));
      }
    });
  }
};
} // namespace

RAPTOR_CHECKER(IndexGuardOffByOneChecker, "IndexGuardOffByOne",
               "`i > len || p[i]` guard lets i == len through and reads one past the end")
