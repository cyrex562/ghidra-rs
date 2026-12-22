
void sqlite3ExprCodeTemp(long param_1,char *param_2,int *param_3)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  long in_FS_OFFSET;
  undefined1 local_58 [8];
  code *local_50;
  code *pcStack_48;
  short local_34;
  undefined4 local_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  for (; param_2 != (char *)0x0; param_2 = *(char **)(*(long *)(param_2 + 0x20) + 8)) {
    while( true ) {
      if ((*(uint *)(param_2 + 4) & 0x41000) == 0) {
        if ((*(char *)(param_1 + 0x23) == '\0') || (*param_2 == -0x51)) goto LAB_00478e93;
        local_34 = 2;
        local_30 = 0;
        local_50 = exprNodeIsConstant;
        pcStack_48 = sqlite3SelectWalkFail;
        walkExpr(local_58);
        if (local_34 == 0) goto LAB_00478e93;
        *param_3 = 0;
        if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
          sqlite3ExprCodeRunJustOnce(param_1,param_2,0xffffffff);
          return;
        }
        goto LAB_00478fc0;
      }
      if ((*(uint *)(param_2 + 4) & 0x40000) != 0) break;
      param_2 = *(char **)(param_2 + 0x10);
      if (param_2 == (char *)0x0) goto LAB_00478e93;
    }
  }
LAB_00478e93:
  if (*(char *)(param_1 + 0x1f) == '\0') {
    iVar3 = *(int *)(param_1 + 0x38) + 1;
    *(int *)(param_1 + 0x38) = iVar3;
  }
  else {
    bVar1 = *(char *)(param_1 + 0x1f) - 1;
    *(byte *)(param_1 + 0x1f) = bVar1;
    iVar3 = *(int *)(param_1 + 200 + (ulong)bVar1 * 4);
  }
  iVar2 = sqlite3ExprCodeTarget(param_1,param_2,iVar3);
  if (iVar2 == iVar3) {
    *param_3 = iVar3;
  }
  else {
    if (iVar3 != 0) {
      bVar1 = *(byte *)(param_1 + 0x1f);
      if (bVar1 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar1 + 1;
        *(int *)(param_1 + 200 + (ulong)bVar1 * 4) = iVar3;
      }
    }
    *param_3 = 0;
  }
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_00478fc0:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

