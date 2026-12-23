
undefined8 *
FUN_140005d90(undefined1 (*param_1) [16],double *param_2,longlong *param_3,longlong param_4)

{
  undefined8 uVar1;
  undefined8 local_88 [10];
  longlong local_38;
  undefined8 *local_30;
  undefined8 local_28;
  uint local_20;
  ushort local_1c;
  
  uVar1 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar1 == 0) {
    local_30 = local_88;
    local_38 = 0;
    local_28 = 0x3b9aca0000000046;
    local_20 = 0;
    local_1c = 0;
    FUN_140002f60(&local_38,param_1,param_2);
    if (local_30 != (undefined8 *)0x0) {
      *(undefined1 *)((longlong)local_30 + (ulonglong)local_20) = 0;
      if ((local_28._4_4_ != 0) && ((local_1c & 0x400) == 0)) {
        local_30 = FUN_14001d270(&local_38);
      }
    }
  }
  else {
    local_30 = (undefined8 *)0x0;
  }
  return local_30;
}

