
bool sqlite3ResolveExprNames(long *param_1,long param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  bool bVar4;
  int iVar5;
  long in_FS_OFFSET;
  long *local_48;
  code *local_40;
  code *local_38;
  undefined8 local_30;
  long *local_20;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == 0) {
    bVar4 = false;
  }
  else {
    local_30 = 0;
    uVar1 = *(uint *)(param_1 + 5);
    *(uint *)(param_1 + 5) = uVar1 & 0xf7ff6fef;
    local_48 = (long *)*param_1;
    local_40 = resolveExprStep;
    local_38 = resolveSelectStep;
    if ((uVar1 & 0x80000) != 0) {
      local_38 = (code *)0x0;
    }
    iVar2 = *(int *)(*local_48 + 0x94);
    iVar5 = *(int *)(param_2 + 0x28) + *(int *)((long)local_48 + 0x114);
    *(int *)((long)local_48 + 0x114) = iVar5;
    local_20 = param_1;
    if (iVar2 < iVar5) {
      sqlite3ErrorMsg(local_48,"Expression tree is too large (maximum depth %d)",iVar2);
    }
    else {
      walkExpr(&local_48);
      *(int *)((long)local_48 + 0x114) = *(int *)((long)local_48 + 0x114) - *(int *)(param_2 + 0x28)
      ;
      uVar3 = *(uint *)(param_1 + 5);
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | uVar3 & 0x8010;
      *(uint *)(param_1 + 5) = uVar1 & 0x8009010 | uVar3;
      if (*(int *)((long)param_1 + 0x24) < 1) {
        bVar4 = 0 < (int)local_48[6];
        goto LAB_004380f0;
      }
    }
    bVar4 = true;
  }
LAB_004380f0:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return bVar4;
}

