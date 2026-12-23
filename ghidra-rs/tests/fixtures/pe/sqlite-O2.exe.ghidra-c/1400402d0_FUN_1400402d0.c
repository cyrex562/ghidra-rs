
ulonglong FUN_1400402d0(byte *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  
  if (param_2 < 0x80) {
    *param_1 = (byte)param_2;
    return 1;
  }
  if (param_2 < 0x4000) {
    *param_1 = (byte)(param_2 >> 7) | 0x80;
    param_1[1] = (byte)param_2 & 0x7f;
    return 2;
  }
  uVar1 = FUN_140046070(param_1,param_2);
  return uVar1;
}

