
ulong64 __cdecl __fixunsdfdi(double param_1)

{
  byte bVar1;
  uint uVar2;
  char cVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar5 = param_1._4_4_ >> 0x14 & 0x7ff;
  uVar6 = (param_1._4_4_ & 0xfffff) + 0xfffff + (uint)(param_1._0_4_ != 0) +
          (uint)(0xfffffffe < param_1._0_4_ - 1);
  uVar2 = 0;
  uVar4 = 0;
  if (0x3fe < uVar5 && -1 < (longlong)param_1) {
    uVar2 = 0xffffffff;
    uVar4 = 0xffffffff;
    if (0xffffffbf < uVar5 - 0x43f) {
      cVar3 = (char)(param_1._4_4_ >> 0x14);
      if (uVar5 < 0x433) {
        bVar1 = 0x33 - cVar3;
        uVar2 = param_1._0_4_ >> (bVar1 & 0x1f) | uVar6 << 0x20 - (bVar1 & 0x1f);
        uVar6 = uVar6 >> (bVar1 & 0x1f);
        if ((bVar1 & 0x20) == 0) {
          uVar4 = uVar6;
        }
        else {
          uVar4 = 0;
          uVar2 = uVar6;
        }
      }
      else {
        bVar1 = cVar3 + 0xd;
        uVar4 = uVar6 << (bVar1 & 0x1f) | param_1._0_4_ >> 0x20 - (bVar1 & 0x1f);
        uVar5 = param_1._0_4_ << (bVar1 & 0x1f);
        if ((bVar1 & 0x20) == 0) {
          uVar2 = uVar5;
        }
        else {
          uVar2 = 0;
          uVar4 = uVar5;
        }
      }
    }
  }
  return CONCAT44(uVar4,uVar2);
}

