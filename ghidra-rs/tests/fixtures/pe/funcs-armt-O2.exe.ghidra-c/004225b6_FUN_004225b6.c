
void FUN_004225b6(undefined4 *param_1,uint param_2)

{
  short sVar1;
  uint uVar2;
  
  if (param_2 == 0) {
    sVar1 = 0;
    uVar2 = 0;
  }
  else {
    uVar2 = LZCOUNT(param_2);
    sVar1 = ((ushort)((param_2 >> 1) >> ((uVar2 | 0x20) ^ 0x3f)) | (ushort)(0 << (uVar2 & 0x1f))) +
            ((ushort)uVar2 ^ 0x1f) + 0x3fff;
    uVar2 = param_2 << (uVar2 & 0x1f) | 0x80000000;
  }
  *(short *)(param_1 + 2) = sVar1;
  *param_1 = 0;
  param_1[1] = uVar2;
  return;
}

