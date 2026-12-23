
int FUN_10023154(uint param_1,int param_2,int param_3,int param_4)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  byte bVar11;
  byte bVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  uint local_38 [4];
  undefined4 uStack_28;
  undefined4 local_24;
  undefined4 uStack_20;
  undefined4 local_1c;
  
  if ((param_2 == 0 && param_4 == 0) && (param_1 == 0 && param_3 == 0)) {
    iVar17 = 0;
  }
  else {
    uVar16 = LZCOUNT(param_3) + 0x20;
    iVar17 = LZCOUNT(param_1) + 0x20;
    if (param_4 != 0) {
      uVar16 = LZCOUNT(param_4);
    }
    if (param_2 != 0) {
      iVar17 = LZCOUNT(param_2);
    }
    if (param_3 == 0 && param_4 == 0) {
      uVar16 = iVar17 + 0x40;
    }
    if ((uVar16 ^ 0x7f) < 0x18) {
      uVar13 = param_1 << (0x17 - (uVar16 ^ 0x7f) & 0xff) ^ 0x800000;
    }
    else {
      local_38[0] = param_1;
      local_38[1] = param_2;
      local_38[2] = param_3;
      local_38[3] = param_4;
      uStack_28 = 0;
      bVar4 = (byte)param_1;
      bVar5 = (byte)(param_1 >> 8);
      bVar6 = (byte)(param_1 >> 0x10);
      bVar1 = (byte)(param_1 >> 0x18);
      local_1c = 0;
      local_24 = 0;
      uStack_20 = 0;
      bVar7 = (byte)param_2;
      bVar8 = (byte)((uint)param_2 >> 8);
      bVar9 = (byte)((uint)param_2 >> 0x10);
      bVar2 = (byte)((uint)param_2 >> 0x18);
      bVar10 = (byte)param_4;
      bVar11 = (byte)((uint)param_4 >> 8);
      bVar12 = (byte)((uint)param_4 >> 0x10);
      bVar3 = (byte)((uint)param_4 >> 0x18);
      uVar14 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1)
                                        << 1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                     bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                               bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                             bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                           bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 | bVar9 >> 2 & 1)
                                        << 1 | bVar9 >> 3 & 1) << 1 | bVar9 >> 4 & 1) << 1 |
                                     bVar9 >> 5 & 1) << 1 | bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      if (param_1 != 0) {
        uVar14 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1
                                          ) << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                       bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                                 bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                               bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                             bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1
                                          ) << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                       bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
      }
      uVar18 = 0x67 - uVar16;
      iVar17 = LZCOUNT((uint)(byte)((((((((bVar10 & 1) << 1 | bVar10 >> 1 & 1) << 1 |
                                        bVar10 >> 2 & 1) << 1 | bVar10 >> 3 & 1) << 1 |
                                      bVar10 >> 4 & 1) << 1 | bVar10 >> 5 & 1) << 1 |
                                    bVar10 >> 6 & 1) << 1 | bVar10 >> 7) << 0x18 |
                       (uint)(byte)((((((((bVar11 & 1) << 1 | bVar11 >> 1 & 1) << 1 |
                                        bVar11 >> 2 & 1) << 1 | bVar11 >> 3 & 1) << 1 |
                                      bVar11 >> 4 & 1) << 1 | bVar11 >> 5 & 1) << 1 |
                                    bVar11 >> 6 & 1) << 1 | bVar11 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar12 & 1) << 1 | bVar12 >> 1 & 1) << 1 |
                                        bVar12 >> 2 & 1) << 1 | bVar12 >> 3 & 1) << 1 |
                                      bVar12 >> 4 & 1) << 1 | bVar12 >> 5 & 1) << 1 |
                                    bVar12 >> 6 & 1) << 1 | bVar12 >> 7) << 8 |
                       (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) +
               0x20;
      uVar15 = (uVar18 & 0x7f) >> 5;
      bVar2 = (byte)param_3;
      bVar3 = (byte)((uint)param_3 >> 8);
      bVar4 = (byte)((uint)param_3 >> 0x10);
      bVar1 = (byte)((uint)param_3 >> 0x18);
      if (param_3 != 0) {
        iVar17 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                                 bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                               bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                             bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1
                                          ) << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                       bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
      }
      if (param_1 == 0 && param_2 == 0) {
        uVar14 = iVar17 + 0x40;
      }
      uVar13 = 0xffffffff;
      if (uVar14 == (uVar18 & 0x7f)) {
        uVar13 = 0xfffffffe;
      }
      uVar13 = uVar13 & (((local_38[uVar15 + 1] << 1) << (uVar18 & 0x1f ^ 0x1f) |
                         local_38[uVar15] >> (uVar18 & 0x1f)) ^ 0x1000000) + 1 >> 1;
    }
    iVar17 = uVar13 + (-uVar16 - 2 & 0xff) * 0x800000;
  }
  return iVar17;
}

