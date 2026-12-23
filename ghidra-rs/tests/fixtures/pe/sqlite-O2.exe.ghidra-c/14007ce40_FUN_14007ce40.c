
undefined2 FUN_14007ce40(char *param_1,undefined4 param_2)

{
  char cVar1;
  undefined2 uVar2;
  undefined6 extraout_var;
  char *pcVar3;
  undefined1 local_48 [8];
  code *local_40;
  undefined8 local_38;
  undefined8 uStack_30;
  undefined2 local_24;
  undefined4 local_20;
  
  if (param_1 != (char *)0x0) {
    do {
      if ((*(uint *)(param_1 + 4) & 0x41000) == 0) {
        cVar1 = *param_1;
        if (cVar1 == '3') {
          param_1 = *(char **)(param_1 + 0x10);
          if (param_1 == (char *)0x0) {
            return 0;
          }
        }
        else {
          while (cVar1 == ',') {
            uVar2 = FUN_14007ce40(*(char **)(param_1 + 0x10),param_2);
            if ((int)CONCAT62(extraout_var,uVar2) != 0) {
              return 1;
            }
            param_1 = *(char **)(param_1 + 0x18);
            cVar1 = *param_1;
          }
        }
        local_24 = 0;
        uStack_30 = 0;
        local_38 = 0;
        local_40 = FUN_14007d090;
        local_20 = param_2;
        FUN_14007c080((longlong)local_48,(longlong)param_1);
        return local_24;
      }
      if ((*(uint *)(param_1 + 4) & 0x40000) == 0) {
        pcVar3 = param_1 + 0x10;
      }
      else {
        pcVar3 = (char *)(*(longlong *)(param_1 + 0x20) + 8);
      }
      param_1 = *(char **)pcVar3;
    } while (param_1 != (char *)0x0);
  }
  return 0;
}

