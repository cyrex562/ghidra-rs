
float __cdecl __floatuntisf(ulong128 param_1)

{
  int iVar1;
  int iVar2;
  char cVar3;
  byte bVar4;
  uint uVar5;
  char cVar6;
  ushort uVar7;
  float fVar8;
  byte bVar9;
  char cVar10;
  uint local_40 [12];
  
  if (((uint)param_1 == 0 && param_1._8_4_ == 0) && (param_1._4_4_ == 0 && param_1._12_4_ == 0)) {
    fVar8 = 0.0;
  }
  else {
    iVar1 = 0x1f;
    if (param_1._8_4_ != 0) {
      for (; param_1._8_4_ >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (param_1._12_4_ != 0) {
      for (; param_1._12_4_ >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar4 = (byte)iVar1 ^ 0x1f | 0x20;
    if (param_1._12_4_ != 0) {
      bVar4 = (byte)iVar2 ^ 0x1f;
    }
    iVar1 = 0x1f;
    if (param_1._4_4_ != 0) {
      for (; param_1._4_4_ >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if ((uint)param_1 != 0) {
      for (; (uint)param_1 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar9 = (byte)iVar2 ^ 0x1f | 0x20;
    if (param_1._4_4_ != 0) {
      bVar9 = (byte)iVar1 ^ 0x1f;
    }
    bVar9 = bVar9 + 0x40;
    if (param_1._8_4_ != 0 || param_1._12_4_ != 0) {
      bVar9 = bVar4;
    }
    if ((bVar9 ^ 0x7f) < 0x18) {
      uVar5 = (uint)param_1 << (0x17 - (bVar9 ^ 0x7f) & 0x1f) ^ 0x800000;
    }
    else {
      cVar10 = '\0';
      for (uVar5 = (uint)param_1; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar10 = cVar10 + '\x01';
      }
      cVar6 = '\0';
      for (uVar5 = param_1._4_4_; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar6 = cVar6 + '\x01';
      }
      cVar6 = cVar6 + ' ';
      if ((uint)param_1 != 0) {
        cVar6 = cVar10;
      }
      cVar10 = '\0';
      for (uVar5 = param_1._12_4_; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar10 = cVar10 + '\x01';
      }
      cVar3 = '\0';
      for (uVar5 = param_1._8_4_; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar3 = cVar3 + '\x01';
      }
      cVar10 = cVar10 + ' ';
      if (param_1._8_4_ != 0) {
        cVar10 = cVar3;
      }
      cVar10 = cVar10 + '@';
      if ((uint)param_1 != 0 || param_1._4_4_ != 0) {
        cVar10 = cVar6;
      }
      uVar7 = CONCAT11('g' - bVar9,'g' - bVar9) & 0x7fff;
      local_40[0] = (uint)param_1;
      local_40[2] = param_1._8_4_;
      local_40[4] = 0;
      local_40[5] = 0;
      local_40[6] = 0;
      local_40[7] = 0;
      local_40[3] = param_1._12_4_;
      local_40[1] = param_1._4_4_;
      bVar4 = (byte)uVar7;
      uVar5 = (uint)(bVar4 >> 3 & 0xc);
      bVar4 = bVar4 & 0x1f;
      uVar5 = ~(uint)(cVar10 == (char)(uVar7 >> 8)) &
              ((*(uint *)((int)local_40 + uVar5) >> bVar4 |
               *(int *)((int)local_40 + uVar5 + 4) << 0x20 - bVar4) ^ 0x1000000) + 1 >> 1;
    }
    fVar8 = (float)((uint)(byte)(-bVar9 - 2) * 0x800000 + uVar5);
  }
  return fVar8;
}

