
void FUN_00429f38(uint param_1,uint *param_2)

{
  uint uVar1;
  ushort uVar2;
  uint uVar3;
  
  uVar1 = param_1 & 0x7fffffff;
  if (uVar1 - 0x800000 >> 0x18 < 0x7f) {
    uVar3 = param_1 << 8 | 0x80000000;
    uVar2 = (ushort)(uVar1 >> 0x17) + 0x3f80;
  }
  else if (uVar1 < 0x7f800000) {
    if (uVar1 == 0) {
      uVar3 = 0;
      uVar2 = 0;
    }
    else {
      uVar3 = LZCOUNT(uVar1) + 0x38U & 0x3f;
      uVar2 = 0x3f81U - (short)uVar3 | (ushort)(uVar1 >> (0x17 - uVar3 & 0xff)) ^ 1;
      uVar3 = uVar1 << uVar3 + 8 | 0x80000000;
    }
  }
  else {
    uVar2 = 0x7fff;
    uVar3 = (param_1 & 0x7fffff) * 0x100 + 0x80000000;
  }
  *param_2 = 0;
  param_2[1] = uVar3;
  if (0x7fffffff < param_1) {
    uVar2 = uVar2 | 0x8000;
  }
  *(ushort *)(param_2 + 2) = uVar2;
  return;
}

