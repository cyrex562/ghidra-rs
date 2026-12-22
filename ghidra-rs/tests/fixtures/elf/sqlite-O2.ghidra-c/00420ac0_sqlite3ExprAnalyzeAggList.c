
void sqlite3ExprAnalyzeAggList(undefined8 param_1,int *param_2)

{
  int iVar1;
  long *plVar2;
  long in_FS_OFFSET;
  undefined8 local_78;
  code *local_70;
  code *pcStack_68;
  code *local_60;
  undefined4 local_58;
  undefined8 local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((param_2 != (int *)0x0) && (0 < *param_2)) {
    plVar2 = (long *)(param_2 + 2);
    iVar1 = 0;
    do {
      local_60 = sqlite3WalkerDepthDecrease;
      local_58 = 0;
      local_78 = 0;
      local_70 = analyzeAggregate;
      pcStack_68 = sqlite3WalkerDepthIncrease;
      local_50 = param_1;
      if (*plVar2 != 0) {
        walkExpr(&local_78);
      }
      iVar1 = iVar1 + 1;
      plVar2 = plVar2 + 3;
    } while (iVar1 < *param_2);
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

