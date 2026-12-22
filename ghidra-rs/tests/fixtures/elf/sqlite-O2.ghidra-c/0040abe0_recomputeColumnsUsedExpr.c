
undefined8 recomputeColumnsUsedExpr(long param_1,char *param_2)

{
  ulong uVar1;
  long lVar2;
  
  if (((*param_2 == -0x5a) &&
      (lVar2 = *(long *)(param_1 + 0x28), *(int *)(lVar2 + 0x40) == *(int *)(param_2 + 0x2c))) &&
     (-1 < *(short *)(param_2 + 0x30))) {
    uVar1 = sqlite3ExprColUsed_isra_0(*(short *)(param_2 + 0x30),*(undefined8 *)(param_2 + 0x40));
    *(ulong *)(lVar2 + 0x58) = *(ulong *)(lVar2 + 0x58) | uVar1;
    return 0;
  }
  return 0;
}

