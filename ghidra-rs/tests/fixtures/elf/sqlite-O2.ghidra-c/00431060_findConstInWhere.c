
void findConstInWhere(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  char *pcVar2;
  long in_FS_OFFSET;
  undefined1 local_58 [8];
  code *local_50;
  code *pcStack_48;
  short local_34;
  undefined4 local_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 != (char *)0x0) {
    while ((param_2[4] & 1U) == 0) {
      if (*param_2 != ',') {
        if (*param_2 == '5') {
          pcVar1 = *(char **)(param_2 + 0x18);
          pcVar2 = *(char **)(param_2 + 0x10);
          if (*pcVar1 == -0x5a) {
            local_30 = 0;
            local_34 = 1;
            local_50 = exprNodeIsConstant;
            pcStack_48 = sqlite3SelectWalkFail;
            if ((pcVar2 == (char *)0x0) || (walkExpr(local_58,pcVar2), local_34 != 0)) {
              constInsert(param_1,pcVar1,pcVar2,param_2);
            }
          }
          if (*pcVar2 == -0x5a) {
            local_34 = 1;
            local_30 = 0;
            local_50 = exprNodeIsConstant;
            pcStack_48 = sqlite3SelectWalkFail;
            walkExpr(local_58,pcVar1);
            if (local_34 != 0) {
              if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
                constInsert(param_1,pcVar2,pcVar1,param_2);
                return;
              }
              goto LAB_004311dc;
            }
          }
        }
        break;
      }
      findConstInWhere(param_1,*(undefined8 *)(param_2 + 0x18));
      param_2 = *(char **)(param_2 + 0x10);
      if (param_2 == (char *)0x0) break;
    }
  }
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004311dc:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

