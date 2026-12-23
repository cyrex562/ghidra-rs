
void FUN_004223a0(uint *param_1,undefined4 param_2,uint param_3,int param_4,int param_5,int param_6)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  ushort uVar6;
  short sVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint local_58 [6];
  int iStack_40;
  int local_3c;
  undefined4 uStack_38;
  undefined4 local_34;
  undefined4 uStack_30;
  undefined4 local_2c;
  
  if ((param_4 == 0 && param_6 == 0) && (param_3 == 0 && param_5 == 0)) {
    sVar7 = 0;
    uVar5 = 0;
    uVar9 = 0;
  }
  else {
    uVar8 = LZCOUNT(param_5) + 0x20;
    if (param_6 != 0) {
      uVar8 = LZCOUNT(param_6);
    }
    iVar10 = LZCOUNT(param_3) + 0x20;
    if (param_4 != 0) {
      iVar10 = LZCOUNT(param_4);
    }
    if (param_5 == 0 && param_6 == 0) {
      uVar8 = iVar10 + 0x40;
    }
    if ((uVar8 ^ 0x7f) < 0x40) {
      local_58[0] = param_3;
      local_58[1] = param_4;
      local_58[2] = param_5;
      iVar10 = -((uVar8 ^ 0x40) >> 3 & 0xc);
      uVar5 = (uVar8 ^ 0x40) & 0x1f;
      uVar11 = *(uint *)((int)local_58 + iVar10 + 4);
      uVar9 = uVar11 << uVar5 | (*(uint *)((int)local_58 + iVar10) >> 1) >> (uVar5 ^ 0x1f);
      uVar6 = (ushort)((uVar11 >> 1) >> (uVar5 ^ 0x1f)) |
              (ushort)(*(int *)((int)local_58 + iVar10 + 8) << uVar5);
      uVar5 = *(uint *)((int)local_58 + iVar10) << uVar5;
    }
    else {
      local_3c = param_6;
      uStack_38 = 0;
      bVar2 = (byte)param_6;
      bVar3 = (byte)((uint)param_6 >> 8);
      bVar4 = (byte)((uint)param_6 >> 0x10);
      bVar1 = (byte)((uint)param_6 >> 0x18);
      local_2c = 0;
      local_34 = 0;
      uStack_30 = 0;
      local_58[4] = param_3;
      local_58[5] = param_4;
      iStack_40 = param_5;
      iVar10 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                        << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                     bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                               bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                             bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                           bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8
                       | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) +
               0x20;
      uVar5 = uVar8 ^ 0x3f;
      uVar15 = uVar5 & 0x1f;
      uVar11 = (uVar5 & 0x7f) >> 5;
      uVar14 = uVar15 ^ 0x1f;
      uVar9 = local_58[uVar11 + 5] >> uVar15 | (local_58[uVar11 + 6] << 1) << uVar14;
      uVar13 = (local_58[uVar11 + 5] << 1) << uVar14 | local_58[uVar11 + 4] >> uVar15;
      uVar12 = uVar9 + (0xfffffffe < uVar13);
      uVar11 = (local_58[uVar11 + 6] >> uVar15 | (local_58[uVar11 + 7] << 1) << uVar14) +
               (uint)CARRY4(uVar9,(uint)(0xfffffffe < uVar13));
      uVar9 = uVar12 >> 1 | uVar11 * -0x80000000;
      bVar2 = (byte)param_4;
      bVar3 = (byte)((uint)param_4 >> 8);
      bVar4 = (byte)((uint)param_4 >> 0x10);
      bVar1 = (byte)((uint)param_4 >> 0x18);
      uVar14 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                        << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                     bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                               bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                             bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                           bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8
                       | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) +
               0x20;
      bVar2 = (byte)param_3;
      bVar3 = (byte)(param_3 >> 8);
      bVar4 = (byte)(param_3 >> 0x10);
      bVar1 = (byte)(param_3 >> 0x18);
      if (param_3 != 0) {
        uVar14 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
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
      bVar2 = (byte)param_5;
      bVar3 = (byte)((uint)param_5 >> 8);
      bVar4 = (byte)((uint)param_5 >> 0x10);
      bVar1 = (byte)((uint)param_5 >> 0x18);
      if (param_5 != 0) {
        iVar10 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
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
      if (param_3 == 0 && param_4 == 0) {
        uVar14 = iVar10 + 0x40;
      }
      uVar5 = ((uint)((uVar12 & 1) != 0) << 0x1f | uVar13 + 1 >> 1) &
              ~(uint)(uVar14 == (uVar5 & 0x7f));
      uVar6 = (ushort)((uVar11 & 0xffff) >> 1);
    }
    sVar7 = uVar6 + (short)(uVar8 ^ 0x7f) + 0x3fff;
    uVar9 = uVar9 | 0x80000000;
  }
  *(short *)(param_1 + 2) = sVar7;
  *param_1 = uVar5;
  param_1[1] = uVar9;
  return;
}

