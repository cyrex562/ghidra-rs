
undefined8 sqlite3ExprImpliesExpr(undefined8 param_1,char *param_2,char *param_3,ulong param_4)

{
  char cVar1;
  int iVar2;
  undefined8 uVar3;
  
  if ((param_2 == (char *)0x0) || (param_3 == (char *)0x0)) {
    if (param_2 == param_3) {
      return 1;
    }
  }
  else {
    iVar2 = sqlite3ExprCompare_part_0();
    param_4 = param_4 & 0xffffffff;
    if (iVar2 == 0) {
      return 1;
    }
  }
  cVar1 = *param_3;
  if (cVar1 == '+') {
    iVar2 = sqlite3ExprImpliesExpr(param_1,param_2,*(undefined8 *)(param_3 + 0x10));
    if ((iVar2 != 0) ||
       (iVar2 = sqlite3ExprImpliesExpr
                          (param_1,param_2,*(undefined8 *)(param_3 + 0x18),param_4 & 0xffffffff),
       iVar2 != 0)) {
      return 1;
    }
    cVar1 = *param_3;
    param_4 = param_4 & 0xffffffff;
  }
  if (cVar1 == '3') {
    uVar3 = exprImpliesNotNull(param_1,param_2,*(undefined8 *)(param_3 + 0x10),param_4,0);
    return uVar3;
  }
  return 0;
}

