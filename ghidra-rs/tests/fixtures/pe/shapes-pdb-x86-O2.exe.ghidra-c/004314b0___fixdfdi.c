
long64 __cdecl __fixdfdi(double param_1)

{
  byte bVar1;
  uint uVar2;
  char cVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar4 = param_1._4_4_ >> 0x14 & 0x7ff;
  uVar6 = (param_1._4_4_ & 0xfffff) + 0xfffff + (uint)(param_1._0_4_ != 0) +
          (uint)(0xfffffffe < param_1._0_4_ - 1);
  uVar2 = 0;
  uVar5 = 0;
  if (0x3fe < uVar4) {
    if (uVar4 - 0x43e < 0xffffffc1) {
      uVar2 = 0;
      if (-1 < (longlong)param_1) {
        uVar2 = 0xffffffff;
      }
      uVar5 = 0x7fffffff;
      if (-1 >= (longlong)param_1) {
        uVar5 = 0x80000000;
      }
    }
    else {
      cVar3 = (char)(param_1._4_4_ >> 0x14);
      if (uVar4 < 0x433) {
        bVar1 = 0x33 - cVar3;
        uVar7 = param_1._0_4_ >> (bVar1 & 0x1f) | uVar6 << 0x20 - (bVar1 & 0x1f);
        uVar6 = uVar6 >> (bVar1 & 0x1f);
        if ((bVar1 & 0x20) == 0) {
          uVar4 = uVar6;
        }
        else {
          uVar4 = 0;
          uVar7 = uVar6;
        }
      }
      else {
        bVar1 = cVar3 + 0xd;
        uVar2 = param_1._0_4_ << (bVar1 & 0x1f);
        uVar7 = uVar2;
        uVar4 = uVar6 << (bVar1 & 0x1f) | param_1._0_4_ >> 0x20 - (bVar1 & 0x1f);
        if ((bVar1 & 0x20) != 0) {
          uVar7 = 0;
          uVar4 = uVar2;
        }
      }
      uVar2 = -uVar7;
      uVar5 = -(uint)(uVar7 != 0) - uVar4;
      if (-1 < (longlong)param_1) {
        uVar2 = uVar7;
        uVar5 = uVar4;
      }
    }
  }
  return CONCAT44(uVar5,uVar2);
}

