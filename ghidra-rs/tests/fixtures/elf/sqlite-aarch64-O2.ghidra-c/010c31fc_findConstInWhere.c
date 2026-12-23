
void findConstInWhere(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  char *pcVar2;
  undefined1 auStack_60 [8];
  code *local_58;
  code *pcStack_50;
  short local_3c;
  undefined4 local_38;
  
  if (param_2 != (char *)0x0) {
    while ((param_2[4] & 1U) == 0) {
      if (*param_2 != ',') {
        if (*param_2 != '5') {
          return;
        }
        pcVar1 = *(char **)(param_2 + 0x10);
        pcVar2 = *(char **)(param_2 + 0x18);
        if (*pcVar2 == -0x5a) {
          local_3c = 1;
          local_58 = exprNodeIsConstant;
          pcStack_50 = sqlite3SelectWalkFail;
          local_38 = 0;
          if ((pcVar1 == (char *)0x0) || (walkExpr(auStack_60,pcVar1), local_3c != 0)) {
            constInsert(param_1,pcVar2,pcVar1,param_2);
          }
        }
        if (*pcVar1 != -0x5a) {
          return;
        }
        local_3c = 1;
        local_58 = exprNodeIsConstant;
        pcStack_50 = sqlite3SelectWalkFail;
        local_38 = 0;
        walkExpr(auStack_60,pcVar2);
        if (local_3c == 0) {
          return;
        }
        constInsert(param_1,pcVar1,pcVar2,param_2);
        return;
      }
      findConstInWhere(param_1,*(undefined8 *)(param_2 + 0x18));
      param_2 = *(char **)(param_2 + 0x10);
      if (param_2 == (char *)0x0) {
        return;
      }
    }
  }
  return;
}

