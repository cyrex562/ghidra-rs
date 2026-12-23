
void FUN_14009b530(undefined8 *param_1,char *param_2)

{
  char *pcVar1;
  char *pcVar2;
  undefined1 local_58 [8];
  code *local_50;
  code *local_48;
  short local_34;
  undefined4 local_30;
  
  if (param_2 != (char *)0x0) {
    while ((param_2[4] & 1U) == 0) {
      if (*param_2 != ',') {
        if (*param_2 != '5') {
          return;
        }
        pcVar1 = *(char **)(param_2 + 0x10);
        pcVar2 = *(char **)(param_2 + 0x18);
        if (*pcVar2 == -0x5a) {
          local_34 = 1;
          local_50 = FUN_14007bef0;
          local_48 = FUN_14007c060;
          local_30 = 0;
          if ((pcVar1 == (char *)0x0) ||
             (FUN_14007c080((longlong)local_58,(longlong)pcVar1), local_34 != 0)) {
            FUN_14009b8f0(param_1,pcVar2,pcVar1,param_2);
          }
        }
        if (*pcVar1 != -0x5a) {
          return;
        }
        local_34 = 1;
        local_50 = FUN_14007bef0;
        local_48 = FUN_14007c060;
        local_30 = 0;
        FUN_14007c080((longlong)local_58,(longlong)pcVar2);
        if (local_34 == 0) {
          return;
        }
        FUN_14009b8f0(param_1,pcVar1,pcVar2,param_2);
        return;
      }
      FUN_14009b530(param_1,*(char **)(param_2 + 0x18));
      param_2 = *(char **)(param_2 + 0x10);
      if (param_2 == (char *)0x0) {
        return;
      }
    }
  }
  return;
}

