
uint FUN_004061d0(uint param_1)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  double in_d0;
  undefined8 uVar11;
  
  if (!NAN(in_d0)) {
    uVar7 = (uint)((ulonglong)in_d0 >> 0x20);
    uVar6 = SUB84(in_d0,0);
    if ((uVar7 & 0x7fffffff) < 0x7ff00000) {
      iVar9 = LZCOUNT(uVar6 << 1) + 0x20;
      uVar5 = uVar7 << 1 | uVar6 >> 0x1f;
      uVar8 = (uVar7 & 0x7fffffff) >> 0x14;
      if (uVar5 != 0) {
        iVar9 = LZCOUNT(uVar5);
      }
      if (uVar8 == 0) {
        uVar8 = 0xb - iVar9;
      }
      if ((int)param_1 < 0) {
        if ((int)param_1 <= (int)-uVar8) {
          if ((int)param_1 < (int)(-0x34 - uVar8)) {
            return 0;
          }
          uVar7 = uVar7 & 0xfffff;
          iVar9 = 1 - (param_1 + uVar8);
          if (0 < (int)uVar8) {
            uVar7 = uVar7 + 0x100000;
          }
          if ((int)-param_1 < iVar9) {
            iVar9 = -param_1;
          }
          uVar5 = iVar9 - 1U & 0x3f;
          uVar8 = uVar7 << (0x20 - uVar5 & 0xff) | uVar6 >> uVar5;
          uVar10 = uVar5 - 0x20;
          if (-1 < (int)uVar10) {
            uVar8 = uVar7 >> (uVar10 & 0xff);
          }
          uVar7 = uVar7 >> uVar5;
          if (-1 < (int)uVar10) {
            uVar7 = 0;
          }
          bVar2 = (byte)((ulonglong)in_d0 >> 0x20);
          bVar3 = (byte)((ulonglong)in_d0 >> 0x28);
          bVar4 = (byte)((ulonglong)in_d0 >> 0x30);
          bVar1 = (byte)((ulonglong)in_d0 >> 0x38);
          uVar10 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                            bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                          bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                        bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                           (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                            bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                          bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                        bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
          bVar2 = SUB81(in_d0,0);
          bVar3 = (byte)((ulonglong)in_d0 >> 8);
          bVar4 = (byte)((ulonglong)in_d0 >> 0x10);
          bVar1 = (byte)((ulonglong)in_d0 >> 0x18);
          if (uVar6 != 0) {
            uVar10 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                             (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                              bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                            bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                          bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                             (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                              bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                            bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                          bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                             (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
          }
          return ((uint)((uVar7 + (0xfffffffe < uVar8) & 1) != 0) << 0x1f | uVar8 + 1 >> 1) &
                 ~(uint)(uVar5 == uVar10);
        }
      }
      else {
        if ((int)(0x7fe - uVar8) < (int)param_1) {
          uVar11 = VectorShiftLeft(0x8000000080000000,0x20,0x40,0);
          uVar11 = VectorBitwiseInsertIfFalse(in_d0,0x7ff0000000000000,uVar11);
          return (uint)uVar11;
        }
        if ((int)(uVar8 + param_1) < 1) {
          uVar6 = uVar6 << (param_1 & 0xff);
          if (-1 < (int)(param_1 - 0x20)) {
            uVar6 = 0;
          }
          return uVar6;
        }
        if ((int)uVar8 < 1) {
          uVar6 = uVar6 << (1 - uVar8 & 0xff);
          if (-1 < (int)(-0x1f - uVar8)) {
            uVar6 = 0;
          }
          return uVar6;
        }
      }
      in_d0 = (double)((ulonglong)in_d0 & 0xffffffff);
    }
  }
  return SUB84(in_d0,0);
}

