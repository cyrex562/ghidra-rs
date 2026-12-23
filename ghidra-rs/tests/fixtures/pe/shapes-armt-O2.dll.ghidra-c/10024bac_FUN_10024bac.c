
void FUN_10024bac(undefined4 *param_1,uint param_2)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  
  if (param_2 == 0) {
    uVar1 = 0;
    uVar3 = 0;
  }
  else {
    uVar3 = param_2;
    if ((int)param_2 < 0) {
      uVar3 = -param_2;
    }
    uVar2 = LZCOUNT(uVar3);
    uVar1 = ((ushort)uVar2 ^ 0x1f) +
            ((ushort)((uVar3 >> 1) >> ((uVar2 | 0x20) ^ 0x3f)) | (ushort)(0 << (uVar2 & 0x1f))) +
            0x3fff;
    if ((int)param_2 < 0) {
      uVar1 = uVar1 | 0x8000;
    }
    uVar3 = uVar3 << (uVar2 & 0x1f) | 0x80000000;
  }
  *(ushort *)(param_1 + 2) = uVar1;
  *param_1 = 0;
  param_1[1] = uVar3;
  return;
}

