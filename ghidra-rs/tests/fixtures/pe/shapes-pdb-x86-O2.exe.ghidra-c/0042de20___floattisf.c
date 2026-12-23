
float __cdecl __floattisf(ulong128 param_1)

{
  int iVar1;
  int iVar2;
  char cVar3;
  char cVar4;
  uint uVar5;
  uint uVar6;
  float fVar7;
  char cVar8;
  ushort uVar9;
  uint uVar10;
  byte bVar11;
  byte bVar12;
  uint local_40 [12];
  
  if (((uint)param_1 == 0 && param_1._8_4_ == 0) && (param_1._4_4_ == 0 && param_1._12_4_ == 0)) {
    fVar7 = 0.0;
  }
  else {
    uVar5 = (int)param_1._12_4_ >> 0x1f;
    local_40[0] = ((uint)param_1 ^ uVar5) - uVar5;
    uVar6 = (uint)(((uint)param_1 ^ uVar5) < uVar5);
    uVar10 = (param_1._4_4_ ^ uVar5) - uVar5;
    local_40[1] = uVar10 - uVar6;
    uVar6 = (uint)((param_1._4_4_ ^ uVar5) < uVar5 || uVar10 < uVar6);
    uVar10 = (param_1._8_4_ ^ uVar5) - uVar5;
    local_40[2] = uVar10 - uVar6;
    local_40[3] = ((param_1._12_4_ ^ uVar5) - uVar5) -
                  (uint)((param_1._8_4_ ^ uVar5) < uVar5 || uVar10 < uVar6);
    iVar1 = 0x1f;
    if (local_40[3] != 0) {
      for (; local_40[3] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    uVar6 = param_1._12_4_ & 0x80000000;
    iVar2 = 0x1f;
    if (local_40[2] != 0) {
      for (; local_40[2] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar11 = (byte)iVar2 ^ 0x1f | 0x20;
    if (local_40[3] != 0) {
      bVar11 = (byte)iVar1 ^ 0x1f;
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
    bVar12 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_40[1] != 0) {
      bVar12 = (byte)iVar2 ^ 0x1f;
    }
    bVar12 = bVar12 + 0x40;
    if (local_40[2] != 0 || local_40[3] != 0) {
      bVar12 = bVar11;
    }
    if ((bVar12 ^ 0x7f) < 0x18) {
      uVar10 = local_40[0] << (0x17 - (bVar12 ^ 0x7f) & 0x1f) ^ 0x800000;
    }
    else {
      cVar4 = '\0';
      for (uVar10 = param_1._4_4_; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        cVar4 = cVar4 + '\x01';
      }
      cVar8 = '\0';
      for (uVar10 = (uint)param_1; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        cVar8 = cVar8 + '\x01';
      }
      cVar4 = cVar4 + ' ';
      if ((uint)param_1 != 0) {
        cVar4 = cVar8;
      }
      cVar8 = '\0';
      for (; (param_1._12_4_ & 1) == 0; param_1._12_4_ = param_1._12_4_ >> 1 | 0x80000000) {
        cVar8 = cVar8 + '\x01';
      }
      cVar3 = '\0';
      for (uVar10 = param_1._8_4_; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        cVar3 = cVar3 + '\x01';
      }
      cVar8 = cVar8 + ' ';
      if (param_1._8_4_ != 0) {
        cVar8 = cVar3;
      }
      cVar8 = cVar8 + '@';
      if ((uint)param_1 != 0 || param_1._4_4_ != 0) {
        cVar8 = cVar4;
      }
      uVar9 = CONCAT11('g' - bVar12,'g' - bVar12) & 0x7fff;
      local_40[4] = 0;
      local_40[5] = 0;
      local_40[6] = 0;
      local_40[7] = 0;
      bVar11 = (byte)uVar9;
      uVar10 = (uint)(bVar11 >> 3 & 0xc);
      bVar11 = bVar11 & 0x1f;
      uVar10 = ~(uint)(cVar8 == (char)(uVar9 >> 8)) &
               ((*(uint *)((int)local_40 + uVar10) >> bVar11 |
                *(int *)((int)local_40 + uVar10 + 4) << 0x20 - bVar11) ^ 0x1000000) + 1 >> 1;
    }
    fVar7 = (float)((uint)(byte)(-bVar12 - 2) * 0x800000 + uVar10 | uVar6);
  }
  return fVar7;
}

