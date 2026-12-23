
undefined8
sqlite3ExprImpliesExpr(undefined8 param_1,undefined8 param_2,char *param_3,undefined4 param_4)

{
  int iVar1;
  char cVar2;
  
  iVar1 = sqlite3ExprCompare();
  if (iVar1 != 0) {
    cVar2 = *param_3;
    if (cVar2 == '+') {
      iVar1 = sqlite3ExprImpliesExpr(param_1,param_2,*(undefined8 *)(param_3 + 0x10),param_4);
      if (iVar1 != 0) {
        return 1;
      }
      iVar1 = sqlite3ExprImpliesExpr(param_1,param_2,*(undefined8 *)(param_3 + 0x18),param_4);
      if (iVar1 != 0) {
        return 1;
      }
      cVar2 = *param_3;
    }
    if ((cVar2 != '3') ||
       (iVar1 = exprImpliesNotNull(param_1,param_2,*(undefined8 *)(param_3 + 0x10),param_4,0),
       iVar1 == 0)) {
      return 0;
    }
  }
  return 1;
}

