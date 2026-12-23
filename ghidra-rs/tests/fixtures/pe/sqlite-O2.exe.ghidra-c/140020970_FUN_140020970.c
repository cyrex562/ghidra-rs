
undefined8 * FUN_140020970(longlong param_1,undefined1 (*param_2) [16],double *param_3)

{
  undefined8 local_78 [9];
  longlong local_30;
  undefined8 *local_28;
  undefined4 local_20;
  int local_1c;
  uint local_18;
  ushort local_14;
  
  local_1c = *(int *)(param_1 + 0x88);
  local_28 = local_78;
  local_20 = 0x46;
  local_18 = 0;
  local_14 = 0x100;
  local_30 = param_1;
  FUN_140002f60(&local_30,param_2,param_3);
  if (((local_28 == (undefined8 *)0x0) ||
      (*(undefined1 *)((longlong)local_28 + (ulonglong)local_18) = 0, local_1c == 0)) ||
     ((local_14 & 0x400) != 0)) {
  }
  else {
    local_28 = FUN_14001d270(&local_30);
  }
  if ((((char)local_14 == '\a') && (*(char *)(param_1 + 99) == '\0')) &&
     (*(char *)(param_1 + 100) == '\0')) {
    *(undefined1 *)(param_1 + 99) = 1;
    if (0 < *(int *)(param_1 + 0xe4)) {
      *(undefined4 *)(param_1 + 0x198) = 1;
    }
    *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
    *(undefined2 *)(param_1 + 0x1a4) = 0;
    if (*(longlong *)(param_1 + 0x160) != 0) {
      *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
    }
  }
  return local_28;
}

