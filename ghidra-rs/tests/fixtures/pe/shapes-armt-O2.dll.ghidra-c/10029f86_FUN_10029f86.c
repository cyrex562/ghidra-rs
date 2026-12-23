
void FUN_10029f86(uint param_1,uint *param_2)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  
  uVar1 = param_1 & 0x7fff;
  if ((uVar1 - 0x400 & 0xffff) >> 0xb < 0xf) {
    uVar3 = (short)(uVar1 >> 10) + 0x3ff0;
    uVar1 = param_1 << 0x15 | 0x80000000;
  }
  else if (uVar1 < 0x7c00) {
    if (uVar1 == 0) {
      uVar1 = 0;
      uVar3 = 0;
    }
    else {
      uVar2 = LZCOUNT(uVar1 << 0x10) + 0x1bU & 0x1f;
      uVar3 = 0x3ff1U - (short)uVar2 | (ushort)(uVar1 >> (10 - uVar2 & 0xff)) ^ 1;
      uVar1 = uVar1 << uVar2 + 0x15 | 0x80000000;
    }
  }
  else {
    uVar1 = param_1 << 0x15 | 0x80000000;
    uVar3 = 0x7fff;
  }
  *param_2 = 0;
  param_2[1] = uVar1;
  *(ushort *)(param_2 + 2) = ((ushort)param_1 & 0x8000) + uVar3;
  return;
}

