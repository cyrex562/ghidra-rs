
undefined8 agginfoPersistExprCb(long *param_1,char *param_2)

{
  long lVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 uVar4;
  long lVar5;
  
  if (((param_2[5] & 0x60U) != 0) || (lVar1 = *(long *)(param_2 + 0x38), lVar1 == 0)) {
    return 0;
  }
  puVar2 = (undefined8 *)*param_1;
  lVar5 = (long)*(short *)(param_2 + 0x32) * 0x20;
  if (*param_2 == -0x58) {
    if (param_2 != *(char **)(*(long *)(lVar1 + 0x20) + 8 + lVar5)) {
      return 0;
    }
    lVar3 = exprDup(*puVar2,param_2,0,0);
    if (lVar3 == 0) {
      return 0;
    }
    *(long *)(*(long *)(lVar1 + 0x20) + 8 + lVar5) = lVar3;
  }
  else {
    if (param_2 != *(char **)(*(long *)(lVar1 + 0x30) + lVar5)) {
      return 0;
    }
    lVar3 = exprDup(*puVar2,param_2,0,0);
    if (lVar3 == 0) {
      return 0;
    }
    *(long *)(*(long *)(lVar1 + 0x30) + lVar5) = lVar3;
  }
  uVar4 = sqlite3ExprListAppend(puVar2,puVar2[0xb],lVar3);
  puVar2[0xb] = uVar4;
  return 0;
}

