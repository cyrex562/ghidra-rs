
double __cdecl __floattidf(ulong128 param_1)

{
  int iVar1;
  int iVar2;
  char cVar3;
  uint uVar4;
  uint uVar5;
  byte bVar6;
  char cVar7;
  ushort uVar8;
  uint uVar9;
  byte bVar10;
  char cVar11;
  uint uVar12;
  double dVar13;
  uint local_40 [12];
  
  if (((uint)param_1 == 0 && param_1._8_4_ == 0) && (param_1._4_4_ == 0 && param_1._12_4_ == 0)) {
    dVar13 = 0.0;
  }
  else {
    uVar4 = (int)param_1._12_4_ >> 0x1f;
    local_40[0] = ((uint)param_1 ^ uVar4) - uVar4;
    uVar5 = (uint)(((uint)param_1 ^ uVar4) < uVar4);
    uVar9 = (param_1._4_4_ ^ uVar4) - uVar4;
    local_40[1] = uVar9 - uVar5;
    uVar5 = (uint)((param_1._4_4_ ^ uVar4) < uVar4 || uVar9 < uVar5);
    uVar9 = (param_1._8_4_ ^ uVar4) - uVar4;
    local_40[2] = uVar9 - uVar5;
    local_40[3] = ((param_1._12_4_ ^ uVar4) - uVar4) -
                  (uint)((param_1._8_4_ ^ uVar4) < uVar4 || uVar9 < uVar5);
    iVar1 = 0x1f;
    if (local_40[2] != 0) {
      for (; local_40[2] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    uVar5 = param_1._12_4_ & 0x80000000;
    iVar2 = 0x1f;
    if (local_40[3] != 0) {
      for (; local_40[3] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar6 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_40[3] != 0) {
      bVar6 = (byte)iVar2 ^ 0x1f;
    }
    iVar1 = 0x1f;
    if (local_40[0] != 0) {
      for (; local_40[0] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (local_40[1] != 0) {
      for (; local_40[1] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar10 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_40[1] != 0) {
      bVar10 = (byte)iVar2 ^ 0x1f;
    }
    bVar10 = bVar10 + 0x40;
    if (local_40[2] != 0 || local_40[3] != 0) {
      bVar10 = bVar6;
    }
    if ((bVar10 ^ 0x7f) < 0x35) {
      bVar6 = 0x34 - (bVar10 ^ 0x7f);
      uVar9 = local_40[1] << (bVar6 & 0x1f) | local_40[0] >> 0x20 - (bVar6 & 0x1f);
      local_40[0] = local_40[0] << (bVar6 & 0x1f);
      if ((bVar6 & 0x20) == 0) {
        uVar4 = local_40[0];
      }
      else {
        uVar4 = 0;
        uVar9 = local_40[0];
      }
      uVar9 = uVar9 ^ 0x100000;
    }
    else {
      cVar7 = '\0';
      for (uVar9 = param_1._4_4_; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        cVar7 = cVar7 + '\x01';
      }
      cVar11 = '\0';
      for (uVar9 = (uint)param_1; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        cVar11 = cVar11 + '\x01';
      }
      cVar7 = cVar7 + ' ';
      if ((uint)param_1 != 0) {
        cVar7 = cVar11;
      }
      cVar11 = '\0';
      for (; (param_1._12_4_ & 1) == 0; param_1._12_4_ = param_1._12_4_ >> 1 | 0x80000000) {
        cVar11 = cVar11 + '\x01';
      }
      cVar3 = '\0';
      for (uVar9 = param_1._8_4_; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        cVar3 = cVar3 + '\x01';
      }
      cVar11 = cVar11 + ' ';
      if (param_1._8_4_ != 0) {
        cVar11 = cVar3;
      }
      cVar11 = cVar11 + '@';
      if ((uint)param_1 != 0 || param_1._4_4_ != 0) {
        cVar11 = cVar7;
      }
      uVar8 = CONCAT11('J' - bVar10,'J' - bVar10) & 0x7fff;
      bVar6 = (byte)uVar8;
      local_40[4] = 0;
      local_40[5] = 0;
      local_40[6] = 0;
      local_40[7] = 0;
      uVar4 = (uint)(bVar6 >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_40 + uVar4 + 4);
      uVar12 = *(uint *)((int)local_40 + uVar4) >> (bVar6 & 0x1f) | uVar9 << 0x20 - (bVar6 & 0x1f);
      uVar9 = ((uVar9 >> (bVar6 & 0x1f) |
               *(int *)((int)local_40 + uVar4 + 8) << 0x20 - (bVar6 & 0x1f)) ^ 0x200000) +
              (uint)(0xfffffffe < uVar12);
      uVar4 = ~(uint)(cVar11 == (char)(uVar8 >> 8)) & (uVar9 * -0x80000000 | uVar12 + 1 >> 1);
      uVar9 = uVar9 >> 1;
    }
    dVar13 = (double)CONCAT44((uint)((ushort)((ushort)bVar10 << 8 ^ 0x7f00) >> 8) * 0x100000 +
                              0x3ff00000 + uVar9 | uVar5,uVar4);
  }
  return dVar13;
}

