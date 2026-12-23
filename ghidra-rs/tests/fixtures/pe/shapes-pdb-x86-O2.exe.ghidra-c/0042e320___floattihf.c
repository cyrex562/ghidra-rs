
float2 __cdecl __floattihf(ulong128 param_1)

{
  int iVar1;
  int iVar2;
  char cVar3;
  byte bVar4;
  uint uVar5;
  byte bVar6;
  uint uVar7;
  char cVar8;
  char cVar9;
  byte bVar10;
  ushort uVar11;
  uint uVar12;
  uint local_40 [4];
  undefined1 local_30 [16];
  
  uVar5 = param_1._4_4_ | param_1._12_4_;
  if (((uint)param_1 != 0 || param_1._8_4_ != 0) || uVar5 != 0) {
    uVar7 = (int)param_1._12_4_ >> 0x1f;
    local_40[0] = ((uint)param_1 ^ uVar7) - uVar7;
    uVar5 = (uint)(((uint)param_1 ^ uVar7) < uVar7);
    uVar12 = (param_1._4_4_ ^ uVar7) - uVar7;
    local_40[1] = uVar12 - uVar5;
    uVar5 = (uint)((param_1._4_4_ ^ uVar7) < uVar7 || uVar12 < uVar5);
    uVar12 = (param_1._8_4_ ^ uVar7) - uVar7;
    local_40[2] = uVar12 - uVar5;
    local_40[3] = ((param_1._12_4_ ^ uVar7) - uVar7) -
                  (uint)((param_1._8_4_ ^ uVar7) < uVar7 || uVar12 < uVar5);
    iVar1 = 0x1f;
    if (local_40[2] != 0) {
      for (; local_40[2] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    uVar5 = param_1._12_4_ >> 0x10;
    iVar2 = 0x1f;
    if (local_40[3] != 0) {
      for (; local_40[3] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar4 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_40[3] != 0) {
      bVar4 = (byte)iVar2 ^ 0x1f;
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
      bVar10 = bVar4;
    }
    bVar4 = bVar10 ^ 0x7f;
    if (bVar4 < 0xb) {
      uVar5 = local_40[0] << (10 - bVar4 & 0x1f) ^ 0x400;
    }
    else {
      cVar8 = '\0';
      for (uVar12 = param_1._4_4_; (uVar12 & 1) == 0; uVar12 = uVar12 >> 1 | 0x80000000) {
        cVar8 = cVar8 + '\x01';
      }
      cVar9 = '\0';
      for (uVar12 = (uint)param_1; (uVar12 & 1) == 0; uVar12 = uVar12 >> 1 | 0x80000000) {
        cVar9 = cVar9 + '\x01';
      }
      cVar8 = cVar8 + ' ';
      if ((uint)param_1 != 0) {
        cVar8 = cVar9;
      }
      cVar9 = '\0';
      for (; (param_1._12_4_ & 1) == 0; param_1._12_4_ = param_1._12_4_ >> 1 | 0x80000000) {
        cVar9 = cVar9 + '\x01';
      }
      cVar3 = '\0';
      for (uVar12 = param_1._8_4_; (uVar12 & 1) == 0; uVar12 = uVar12 >> 1 | 0x80000000) {
        cVar3 = cVar3 + '\x01';
      }
      cVar9 = cVar9 + ' ';
      if (param_1._8_4_ != 0) {
        cVar9 = cVar3;
      }
      cVar9 = cVar9 + '@';
      if ((uint)param_1 != 0 || param_1._4_4_ != 0) {
        cVar9 = cVar8;
      }
      bVar6 = 0x74 - bVar10;
      uVar12 = CONCAT11(bVar6,bVar6) & 0xffffff7f;
      uVar11 = CONCAT11((byte)(uVar12 >> 8) >> 3,cVar9 == (char)uVar12) & 0xcff;
      local_30 = (undefined1  [16])0x0;
      uVar12 = (uint)(uVar11 >> 8);
      if (0xf < bVar4) {
        uVar5 = uVar5 & 0x8000 | 0x7c00;
        goto LAB_0042e4b2;
      }
      uVar5 = ~(uVar11 & 0xff) &
              (((*(uint *)((int)local_40 + uVar12) >> (bVar6 & 0x1f) |
                *(int *)((int)local_40 + uVar12 + 4) << 0x20 - (bVar6 & 0x1f)) ^ 0x800) + 1 & 0xffff
              ) >> 1;
    }
    uVar5 = uVar5 + (uint)(byte)(0x8e - bVar10) * 0x400;
  }
LAB_0042e4b2:
  return (float2)uVar5;
}

