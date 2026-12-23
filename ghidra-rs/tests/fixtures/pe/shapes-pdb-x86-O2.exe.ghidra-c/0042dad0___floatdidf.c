
double __cdecl __floatdidf(long64 param_1)

{
  int iVar1;
  int iVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  byte bVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  double dVar10;
  
  if (param_1 == 0) {
    dVar10 = 0.0;
  }
  else {
    uVar4 = (int)param_1._4_4_ >> 0x1f;
    uVar7 = ((uint)param_1 ^ uVar4) - uVar4;
    uVar4 = ((param_1._4_4_ ^ uVar4) - uVar4) - (uint)(((uint)param_1 ^ uVar4) < uVar4);
    iVar1 = 0x1f;
    if (uVar7 != 0) {
      for (; uVar7 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    uVar8 = param_1._4_4_ & 0x80000000;
    iVar2 = 0x1f;
    if (uVar4 != 0) {
      for (; uVar4 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar3 = (byte)iVar1 ^ 0x1f | 0x20;
    if (uVar4 != 0) {
      bVar3 = (byte)iVar2 ^ 0x1f;
    }
    if ((bVar3 ^ 0x3f) < 0x35) {
      bVar6 = 0x34 - (bVar3 ^ 0x3f);
      uVar4 = uVar4 << (bVar6 & 0x1f) | uVar7 >> 0x20 - (bVar6 & 0x1f);
      uVar7 = uVar7 << (bVar6 & 0x1f);
      if ((bVar6 & 0x20) == 0) {
        uVar5 = uVar7;
      }
      else {
        uVar5 = 0;
        uVar4 = uVar7;
      }
      uVar4 = uVar4 ^ 0x100000;
    }
    else {
      iVar1 = 0;
      for (; (param_1._4_4_ & 1) == 0; param_1._4_4_ = param_1._4_4_ >> 1 | 0x80000000) {
        iVar1 = iVar1 + 1;
      }
      uVar5 = 0;
      for (uVar9 = (uint)param_1; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        uVar5 = uVar5 + 1;
      }
      uVar9 = iVar1 + 0x20;
      if ((uint)param_1 != 0) {
        uVar9 = uVar5;
      }
      bVar6 = 10 - bVar3;
      uVar7 = uVar7 >> (bVar6 & 0x1f) | uVar4 << 0x20 - (bVar6 & 0x1f);
      uVar4 = uVar4 >> (bVar6 & 0x1f);
      if ((bVar6 & 0x20) == 0) {
        uVar5 = uVar4;
      }
      else {
        uVar5 = 0;
        uVar7 = uVar4;
      }
      uVar5 = (uVar5 ^ 0x200000) + (uint)(0xfffffffe < uVar7);
      uVar4 = uVar5 >> 1;
      uVar5 = ~(uint)((bVar6 & 0x3f) == uVar9) & (uVar7 + 1 >> 1 | uVar5 * -0x80000000);
    }
    dVar10 = (double)CONCAT44((uint)((ushort)((ushort)bVar3 << 8 ^ 0x3f00) >> 8) * 0x100000 +
                              0x3ff00000 + uVar4 | uVar8,uVar5);
  }
  return dVar10;
}

