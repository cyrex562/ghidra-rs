
void sqlite3SelectPrep(long *param_1,long param_2,undefined8 param_3)

{
  long *local_60;
  code *pcStack_58;
  code *local_50;
  code *pcStack_48;
  undefined2 local_3c;
  undefined8 local_38;
  
  if ((*(char *)(*param_1 + 99) == '\0') && (-1 < *(char *)(param_2 + 4))) {
    pcStack_58 = sqlite3ExprWalkNoop;
    local_60 = param_1;
    if (*(char *)((long)param_1 + 0x22) != '\0') {
      local_50 = convertCompoundSelectToSubquery;
      pcStack_48 = (code *)0x0;
      sqlite3WalkSelect(&local_60,param_2);
    }
    local_50 = selectExpander;
    pcStack_48 = sqlite3SelectPopWith;
    local_3c = 0;
    sqlite3WalkSelect(&local_60,param_2);
    if (((int)param_1[6] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
      local_50 = resolveSelectStep;
      pcStack_48 = (code *)0x0;
      pcStack_58 = resolveExprStep;
      local_60 = param_1;
      local_38 = param_3;
      sqlite3WalkSelect(&local_60,param_2);
      if (((int)param_1[6] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
        local_50 = sqlite3SelectWalkNoop;
        pcStack_48 = selectAddSubqueryTypeInfo;
        pcStack_58 = sqlite3ExprWalkNoop;
        local_60 = param_1;
        sqlite3WalkSelect(&local_60,param_2);
      }
    }
  }
  return;
}

