
void FUN_1400690c0(longlong *param_1,char *param_2,undefined1 *param_3,undefined1 param_4)

{
  longlong lVar1;
  
  if (((param_2 != (char *)0x0 && param_3 != (undefined1 *)0x0) && (*param_2 == 'x')) &&
     (*(byte *)((longlong)param_1 + 0x10c) < 2)) {
    lVar1 = *param_1;
    *param_3 = param_4;
    if (*(char **)(param_3 + 0x18) != (char *)0x0) {
      FUN_14004fd70(lVar1,*(char **)(param_3 + 0x18));
    }
    *(undefined8 *)(param_3 + 0x18) = 0;
  }
  return;
}

