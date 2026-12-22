
void whereScanInitIndexExpr_constprop_0(long param_1)

{
  undefined1 uVar1;
  
  uVar1 = sqlite3ExprAffinity(*(undefined8 *)(param_1 + 0x18));
  *(undefined1 *)(param_1 + 0x20) = uVar1;
  whereScanNext(param_1);
  return;
}

