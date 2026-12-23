
undefined8 FUN_1400bdca0(longlong param_1,char *param_2)

{
  ushort uVar1;
  
  if (*param_2 == -0x5a) {
    if ((longlong)*(short *)(param_2 + 0x30) < 0) {
      uVar1 = 2;
    }
    else {
      uVar1 = 1;
      if (*(int *)(*(longlong *)(param_1 + 0x28) + (longlong)*(short *)(param_2 + 0x30) * 4) < 0) {
        return 0;
      }
    }
    *(ushort *)(param_1 + 0x24) = *(ushort *)(param_1 + 0x24) | uVar1;
  }
  return 0;
}

