
ulong exprCodeVector(long param_1,char *param_2,undefined4 *param_3)

{
  uint uVar1;
  char cVar2;
  char cVar3;
  char *pcVar4;
  uint uVar5;
  long lVar6;
  ulong uVar7;
  long lVar8;
  undefined1 auStack_90 [8];
  code *local_88;
  code *pcStack_80;
  short local_6c;
  undefined4 local_68;
  
  cVar2 = *param_2;
  cVar3 = cVar2;
  if (cVar2 == -0x51) {
    cVar3 = param_2[2];
  }
  pcVar4 = param_2;
  if (cVar3 != -0x50) {
    if (cVar3 != -0x77) goto LAB_010a49b8;
    pcVar4 = *(char **)(param_2 + 0x20);
  }
  uVar5 = **(uint **)(pcVar4 + 0x20);
  uVar7 = (ulong)uVar5;
  if (uVar5 != 1) {
    *param_3 = 0;
    if (cVar2 == -0x77) {
      uVar7 = sqlite3CodeSubselect(param_1,param_2);
      return uVar7;
    }
    uVar1 = *(int *)(param_1 + 0x38) + 1;
    *(uint *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + uVar5;
    if (0 < (int)uVar5) {
      lVar8 = 8;
      uVar5 = uVar1;
      do {
        lVar6 = *(long *)(*(long *)(param_2 + 0x20) + lVar8);
        if (*(char *)(param_1 + 0x23) == '\0') {
LAB_010a4a4c:
          sqlite3ExprCodeCopy(param_1,lVar6,uVar5);
        }
        else {
          local_6c = 2;
          local_88 = exprNodeIsConstant;
          pcStack_80 = sqlite3SelectWalkFail;
          local_68 = 0;
          if (lVar6 != 0) {
            walkExpr(auStack_90,lVar6);
            if (local_6c == 0) goto LAB_010a4a4c;
          }
          sqlite3ExprCodeRunJustOnce(param_1,lVar6,uVar5);
        }
        uVar7 = uVar7 - 1;
        uVar5 = uVar5 + 1;
        lVar8 = lVar8 + 0x18;
      } while (uVar7 != 0);
    }
    return (ulong)uVar1;
  }
LAB_010a49b8:
  uVar7 = sqlite3ExprCodeTemp(param_1,param_2);
  return uVar7;
}

