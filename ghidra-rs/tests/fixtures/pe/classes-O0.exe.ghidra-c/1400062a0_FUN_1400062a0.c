
void FUN_1400062a0(longlong param_1,longlong param_2,longlong param_3,undefined4 param_4)

{
  char *_Str2;
  int iVar1;
  
  _Str2 = *(char **)(*(longlong *)(param_2 + 0x10) + 8);
  if (*(char **)(param_1 + 8) != _Str2) {
    iVar1 = strcmp(*(char **)(param_1 + 8),_Str2);
    if (iVar1 != 0) {
                    /* WARNING: Could not recover jumptable at 0x0001400062f3. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (**(code **)(**(longlong **)(param_1 + 0x10) + 0x38))
                (*(longlong **)(param_1 + 0x10),param_2,param_3,param_4);
      return;
    }
  }
  if (*(int *)(param_2 + 0x3c) == 0) {
    *(longlong *)(param_2 + 0x20) = param_3;
    *(undefined4 *)(param_2 + 0x30) = param_4;
    *(undefined8 *)(param_2 + 0x28) = *(undefined8 *)(param_2 + 0x50);
    *(undefined4 *)(param_2 + 0x3c) = 1;
  }
  else if ((*(longlong *)(param_2 + 0x28) == *(longlong *)(param_2 + 0x50)) &&
          (*(longlong *)(param_2 + 0x20) == param_3)) {
    if (*(int *)(param_2 + 0x30) == 2) {
      *(undefined4 *)(param_2 + 0x30) = param_4;
    }
  }
  else {
    *(int *)(param_2 + 0x3c) = *(int *)(param_2 + 0x3c) + 1;
    *(undefined4 *)(param_2 + 0x30) = 2;
    *(undefined1 *)(param_2 + 0x4e) = 1;
  }
  return;
}

