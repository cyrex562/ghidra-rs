
double __cdecl __floatundidf(ulong64 param_1)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  byte bVar5;
  uint uVar6;
  byte bVar7;
  uint uVar8;
  double dVar9;
  
  if (param_1 == 0) {
    dVar9 = 0.0;
  }
  else {
    iVar1 = 0x1f;
    if ((uint)param_1 != 0) {
      for (; (uint)param_1 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (param_1._4_4_ != 0) {
      for (; param_1._4_4_ >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar7 = (byte)iVar1 ^ 0x1f | 0x20;
    if (param_1._4_4_ != 0) {
      bVar7 = (byte)iVar2 ^ 0x1f;
    }
    if ((bVar7 ^ 0x3f) < 0x35) {
      bVar5 = 0x34 - (bVar7 ^ 0x3f);
      uVar6 = param_1._4_4_ << (bVar5 & 0x1f) | (uint)param_1 >> 0x20 - (bVar5 & 0x1f);
      uVar3 = (uint)param_1 << (bVar5 & 0x1f);
      if ((bVar5 & 0x20) == 0) {
        uVar4 = uVar3;
      }
      else {
        uVar4 = 0;
        uVar6 = uVar3;
      }
      uVar6 = uVar6 ^ 0x100000;
    }
    else {
      iVar1 = 0;
      for (uVar4 = param_1._4_4_; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x80000000) {
        iVar1 = iVar1 + 1;
      }
      uVar4 = 0;
      for (uVar3 = (uint)param_1; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x80000000) {
        uVar4 = uVar4 + 1;
      }
      uVar3 = iVar1 + 0x20;
      if ((uint)param_1 != 0) {
        uVar3 = uVar4;
      }
      bVar5 = 10 - bVar7;
      uVar4 = (uint)param_1 >> (bVar5 & 0x1f) | param_1._4_4_ << 0x20 - (bVar5 & 0x1f);
      uVar6 = param_1._4_4_ >> (bVar5 & 0x1f);
      if ((bVar5 & 0x20) == 0) {
        uVar8 = uVar6;
      }
      else {
        uVar8 = 0;
        uVar4 = uVar6;
      }
      uVar8 = (uVar8 ^ 0x200000) + (uint)(0xfffffffe < uVar4);
      uVar6 = uVar8 >> 1;
      uVar4 = ~(uint)((bVar5 & 0x3f) == uVar3) & (uVar4 + 1 >> 1 | uVar8 * -0x80000000);
    }
    dVar9 = (double)CONCAT44((uint)((ushort)((ushort)bVar7 << 8 ^ 0x3f00) >> 8) * 0x100000 +
                             0x3ff00000 + uVar6,uVar4);
  }
  return dVar9;
}

