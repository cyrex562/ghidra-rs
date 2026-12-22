
void sqlite3SelectPrep(long *param_1,long param_2,undefined8 param_3)

{
  long in_FS_OFFSET;
  long *local_48;
  code *local_40;
  code *pcStack_38;
  code *pcStack_30;
  undefined2 local_24;
  undefined8 local_20;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(char *)(*param_1 + 99) == '\0') && ((*(byte *)(param_2 + 4) & 0x80) == 0)) {
    local_40 = sqlite3ExprWalkNoop;
    local_48 = param_1;
    if (*(char *)((long)param_1 + 0x22) != '\0') {
      pcStack_38 = convertCompoundSelectToSubquery;
      pcStack_30 = (code *)0x0;
      sqlite3WalkSelect(&local_48);
    }
    local_24 = 0;
    pcStack_38 = selectExpander;
    pcStack_30 = sqlite3SelectPopWith;
    sqlite3WalkSelect(&local_48);
    if (((int)param_1[6] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
      pcStack_30 = (code *)0x0;
      local_40 = resolveExprStep;
      pcStack_38 = resolveSelectStep;
      local_48 = param_1;
      local_20 = param_3;
      sqlite3WalkSelect(&local_48,param_2);
      if (((int)param_1[6] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
        pcStack_30 = selectAddSubqueryTypeInfo;
        local_40 = sqlite3ExprWalkNoop;
        pcStack_38 = sqlite3SelectWalkNoop;
        local_48 = param_1;
        sqlite3WalkSelect(&local_48,param_2);
      }
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

