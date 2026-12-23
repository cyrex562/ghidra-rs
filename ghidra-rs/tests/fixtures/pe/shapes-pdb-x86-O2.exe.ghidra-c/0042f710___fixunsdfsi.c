
uint __cdecl __fixunsdfsi(double param_1)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = param_1._4_4_ >> 0x14 & 0x7ff;
  uVar4 = (param_1._4_4_ & 0xfffff) + 0xfffff + (uint)(param_1._0_4_ != 0) +
          (uint)(0xfffffffe < param_1._0_4_ - 1);
  uVar1 = 0;
  if ((0x3fe < uVar3 && -1 < (longlong)param_1) && (uVar1 = 0xffffffff, 0xffffffdf < uVar3 - 0x41f))
  {
    bVar2 = 0x33 - (char)(param_1._4_4_ >> 0x14);
    uVar1 = uVar4 >> (bVar2 & 0x1f);
    if ((bVar2 & 0x20) == 0) {
      uVar1 = param_1._0_4_ >> (bVar2 & 0x1f) | uVar4 << 0x20 - (bVar2 & 0x1f);
    }
  }
  return uVar1;
}

