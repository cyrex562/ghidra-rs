
int pushDownWhereTerms(undefined8 *param_1,long param_2,char *param_3,int param_4,int param_5)

{
  long lVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  int iVar5;
  undefined8 *local_b0;
  int local_a8;
  int iStack_a4;
  undefined4 local_a0;
  undefined8 local_98;
  undefined8 *local_90;
  code *local_88;
  code *pcStack_80;
  short local_6c;
  undefined8 local_68;
  
  if ((param_3 != (char *)0x0) && ((*(uint *)(param_2 + 4) & 0x2002000) == 0)) {
    if (*(long *)(param_2 + 0x50) == 0) {
      if ((*(long *)(param_2 + 0x70) != 0) && (*(long *)(*(long *)(param_2 + 0x70) + 0x10) == 0)) {
        return 0;
      }
    }
    else {
      lVar4 = param_2;
      do {
        if (*(long *)(lVar4 + 0x70) != 0) {
          return 0;
        }
        lVar4 = *(long *)(lVar4 + 0x50);
      } while (lVar4 != 0);
    }
    if (*(long *)(param_2 + 0x60) != 0) {
      return 0;
    }
    if (*param_3 == ',') {
      iVar5 = 0;
      do {
        iVar2 = pushDownWhereTerms(param_1,param_2,*(undefined8 *)(param_3 + 0x18),param_4,param_5);
        param_3 = *(char **)(param_3 + 0x10);
        iVar5 = iVar2 + iVar5;
      } while (*param_3 == ',');
    }
    else {
      iVar5 = 0;
    }
    if (param_5 == 0) {
      if ((*(uint *)(param_3 + 4) & 1) == 0) goto LAB_010b9ab0;
    }
    else {
      if ((*(uint *)(param_3 + 4) & 1) == 0) {
        return 0;
      }
      if (*(int *)(param_3 + 0x34) != param_4) {
        return 0;
      }
    }
    if (*(int *)(param_3 + 0x34) == param_4) {
LAB_010b9ab0:
      local_6c = 3;
      local_88 = exprNodeIsConstant;
      pcStack_80 = sqlite3SelectWalkFail;
      local_68 = CONCAT44(local_68._4_4_,param_4);
      walkExpr(&local_90,param_3);
      if (local_6c == 0) {
        return iVar5;
      }
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x1000000;
      do {
        uVar3 = exprDup(*param_1,param_3,0,0);
        unsetJoinExpr(uVar3,0xffffffff);
        local_98 = *(undefined8 *)(param_2 + 0x20);
        local_a0 = 0;
        local_b0 = param_1;
        local_a8 = param_4;
        iStack_a4 = param_4;
        lVar4 = substExpr(&local_b0,uVar3);
        if (*(long *)(param_2 + 0x70) != 0) {
          local_68 = *(undefined8 *)(*(long *)(param_2 + 0x70) + 0x10);
          local_88 = exprNodeIsConstantOrGroupBy;
          pcStack_80 = (code *)0x0;
          local_6c = 1;
          local_90 = param_1;
          if ((lVar4 != 0) && (walkExpr(&local_90,lVar4), local_6c == 0)) {
            sqlite3ExprDeleteNN(*param_1,lVar4);
            return iVar5;
          }
        }
        lVar1 = 0x30;
        if ((*(uint *)(param_2 + 4) & 8) != 0) {
          lVar1 = 0x40;
        }
        uVar3 = sqlite3ExprAnd(param_1,*(undefined8 *)(param_2 + lVar1),lVar4);
        *(undefined8 *)(param_2 + lVar1) = uVar3;
        param_2 = *(long *)(param_2 + 0x50);
      } while (param_2 != 0);
      return iVar5 + 1;
    }
  }
  return 0;
}

