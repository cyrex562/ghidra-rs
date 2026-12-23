
void sqlite3ExprCodeTemp(long param_1,char *param_2,int *param_3)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  undefined1 auStack_60 [8];
  code *local_58;
  code *pcStack_50;
  short local_3c;
  undefined4 local_38;
  
  do {
    if (param_2 == (char *)0x0) {
LAB_010a2384:
      if (*(char *)(param_1 + 0x1f) == '\0') {
        iVar3 = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = iVar3;
      }
      else {
        bVar1 = *(char *)(param_1 + 0x1f) - 1;
        *(byte *)(param_1 + 0x1f) = bVar1;
        iVar3 = *(int *)(param_1 + (ulong)bVar1 * 4 + 200);
      }
      iVar2 = sqlite3ExprCodeTarget(param_1,param_2,iVar3);
      if ((iVar2 != iVar3) && (iVar3 != 0)) {
        bVar1 = *(byte *)(param_1 + 0x1f);
        if (bVar1 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar1 + 1;
          *(int *)(param_1 + (ulong)bVar1 * 4 + 200) = iVar3;
        }
        iVar3 = 0;
      }
      *param_3 = iVar3;
      return;
    }
    if ((*(uint *)(param_2 + 4) & 0x41000) == 0) {
      if ((*(char *)(param_1 + 0x23) != '\0') && (*param_2 != -0x51)) {
        local_3c = 2;
        local_58 = exprNodeIsConstant;
        pcStack_50 = sqlite3SelectWalkFail;
        local_38 = 0;
        walkExpr(auStack_60);
        if (local_3c != 0) {
          *param_3 = 0;
          sqlite3ExprCodeRunJustOnce(param_1,param_2,0xffffffff);
          return;
        }
      }
      goto LAB_010a2384;
    }
    if ((*(uint *)(param_2 + 4) >> 0x12 & 1) == 0) {
      param_2 = param_2 + 0x10;
    }
    else {
      param_2 = (char *)(*(long *)(param_2 + 0x20) + 8);
    }
    param_2 = *(char **)param_2;
  } while( true );
}

