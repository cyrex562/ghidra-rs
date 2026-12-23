
undefined2 sqlite3ExprIsConstant(long param_1)

{
  undefined2 uVar1;
  undefined1 auStack_40 [8];
  code *local_38;
  code *pcStack_30;
  undefined2 local_1c;
  undefined4 local_18;
  
  local_1c = 1;
  local_38 = exprNodeIsConstant;
  pcStack_30 = sqlite3SelectWalkFail;
  local_18 = 0;
  uVar1 = 1;
  if (param_1 != 0) {
    walkExpr(auStack_40);
    uVar1 = local_1c;
  }
  return uVar1;
}

