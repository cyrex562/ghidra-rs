
int __cdecl __fixdfsi(double param_1)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = param_1._4_4_ >> 0x14 & 0x7ff;
  uVar4 = (param_1._4_4_ & 0xfffff) + 0xfffff + (uint)(param_1._0_4_ != 0) +
          (uint)(0xfffffffe < param_1._0_4_ - 1);
  uVar1 = 0;
  if (0x3fe < uVar3) {
    if (uVar3 - 0x41e < 0xffffffe1) {
      uVar1 = ((longlong)param_1 < 0) + 0x7fffffff;
    }
    else {
      bVar2 = 0x33 - (char)(param_1._4_4_ >> 0x14);
      uVar3 = uVar4 >> (bVar2 & 0x1f);
      if ((bVar2 & 0x20) == 0) {
        uVar3 = param_1._0_4_ >> (bVar2 & 0x1f) | uVar4 << 0x20 - (bVar2 & 0x1f);
      }
      uVar1 = -uVar3;
      if (-1 < (longlong)param_1) {
        uVar1 = uVar3;
      }
    }
  }
  return uVar1;
}

