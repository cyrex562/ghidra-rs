
void FUN_00423bf4(uint *param_1,uint *param_2,uint param_3)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  char cVar9;
  ushort uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint *puVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  int iVar19;
  uint uVar20;
  int iVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  int iVar28;
  bool bVar29;
  uint local_138 [6];
  int iStack_120;
  int iStack_11c;
  undefined4 local_118;
  undefined4 uStack_114;
  undefined4 local_110;
  undefined4 uStack_10c;
  undefined4 local_108;
  undefined4 uStack_104;
  undefined4 local_100;
  undefined4 uStack_fc;
  uint local_f8;
  uint auStack_f4 [21];
  int local_a0;
  int iStack_9c;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 local_90;
  undefined4 uStack_8c;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 local_80;
  undefined4 uStack_7c;
  uint local_78 [6];
  int local_60;
  int iStack_5c;
  undefined4 local_58;
  undefined4 uStack_54;
  undefined4 local_50;
  undefined4 uStack_4c;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint uStack_34;
  ushort local_30;
  
  uVar13 = 1;
  if ((param_3 != 0) &&
     (uVar13 = 1 << (0x20U - LZCOUNT(((param_3 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff,
     7 < uVar13)) {
    uVar13 = 8;
  }
  uVar22 = (param_3 & 0xffff) >> 3;
  if ((param_3 & 7) != 0) {
    uVar22 = uVar22 + 1;
  }
  uVar12 = (uVar22 + uVar13) - 1 & -uVar13;
  uVar23 = uVar12 & 0xffff;
  uVar18 = uVar23 >> 2;
  uVar10 = 0;
  uVar13 = 0;
  uVar22 = 0;
  switch(uVar18) {
  case 0:
    break;
  case 1:
    uVar12 = *param_2;
    if (uVar12 != 0) {
      uVar13 = uVar12;
      if ((int)uVar12 < 0) {
        uVar13 = -uVar12;
      }
      uVar22 = LZCOUNT(uVar13);
      uVar10 = ((ushort)uVar22 ^ 0x1f) +
               ((ushort)(0 << (uVar22 & 0x1f)) | (ushort)((uVar13 >> 1) >> ((uVar22 | 0x20) ^ 0x3f))
               ) + 0x3fff;
      if ((int)uVar12 < 0) {
        uVar10 = uVar10 | 0x8000;
      }
      uVar22 = uVar13 << (uVar22 & 0x1f) | 0x80000000;
      uVar13 = 0;
    }
    break;
  case 2:
    uVar12 = param_2[1];
    uVar10 = 0;
    if (*param_2 == 0 && uVar12 == 0) {
      uVar13 = 0;
    }
    else {
      auStack_f4[9] = 0;
      auStack_f4[10] = 0;
      auStack_f4[5] = 0;
      auStack_f4[6] = 0;
      auStack_f4[3] = 0;
      auStack_f4[4] = 0;
      uVar13 = (int)uVar12 >> 0x1f;
      uVar22 = *param_2 ^ uVar13;
      auStack_f4[7] = uVar22 - uVar13;
      auStack_f4[8] = ((uVar12 ^ uVar13) - uVar13) - (uint)(uVar22 < uVar13);
      uVar22 = LZCOUNT(auStack_f4[7]) + 0x20;
      if (auStack_f4[8] != 0) {
        uVar22 = LZCOUNT(auStack_f4[8]);
      }
      uVar18 = uVar22 & 0x1f;
      iVar28 = -(uVar22 >> 3 & 0xc);
      uVar13 = *(uint *)((int)auStack_f4 + iVar28 + 0x1c);
      uVar23 = *(uint *)((int)auStack_f4 + iVar28 + 0x20);
      uVar10 = ((ushort)uVar22 ^ 0x3f) +
               ((ushort)(*(int *)((int)auStack_f4 + iVar28 + 0x24) << uVar18) |
               (ushort)((uVar23 >> 1) >> (uVar18 ^ 0x1f))) + 0x3fff;
      if ((int)uVar12 < 0) {
        uVar10 = uVar10 | 0x8000;
      }
      uVar22 = uVar23 << uVar18 | (uVar13 >> 1) >> (uVar18 ^ 0x1f) | 0x80000000;
      uVar13 = uVar13 << uVar18;
    }
    break;
  case 3:
    uVar23 = *param_2;
    uVar18 = param_2[1];
    uVar12 = param_2[2];
    if ((uVar23 != 0 || uVar12 != 0) || uVar18 != 0) {
      uVar13 = (int)uVar12 >> 0x1f;
      uVar22 = uVar23 ^ uVar13;
      uVar27 = uVar18 ^ uVar13;
      auStack_f4[0x13] = uVar22 - uVar13;
      uVar24 = uVar12 ^ uVar13;
      bVar29 = uVar27 - uVar13 < (uint)(uVar13 <= uVar22);
      auStack_f4[0x14] = (uVar27 - uVar13) - (uint)(uVar13 > uVar22);
      local_a0 = (uVar24 - uVar13) - (uint)(uVar13 >= uVar27 && !bVar29);
      iVar28 = LZCOUNT(auStack_f4[0x13]) + 0x20;
      iStack_9c = -(uint)(uVar24 <= uVar13 && (uint)(uVar13 < uVar27 || bVar29) <= uVar24 - uVar13)
                  - uVar13;
      uVar24 = LZCOUNT(local_a0) + 0x20;
      if (iStack_9c != 0) {
        uVar24 = LZCOUNT(iStack_9c);
      }
      if (auStack_f4[0x14] != 0) {
        iVar28 = LZCOUNT(auStack_f4[0x14]);
      }
      if (local_a0 == 0 && iStack_9c == 0) {
        uVar24 = iVar28 + 0x40;
      }
      if ((uVar24 ^ 0x7f) < 0x40) {
        auStack_f4[0xd] = 0;
        auStack_f4[0xe] = 0;
        auStack_f4[0xb] = 0;
        auStack_f4[0xc] = 0;
        auStack_f4[0xf] = auStack_f4[0x13];
        auStack_f4[0x10] = auStack_f4[0x14];
        auStack_f4[0x11] = local_a0;
        iVar28 = -((uVar24 ^ 0x40) >> 3 & 0xc);
        uVar18 = (uVar24 ^ 0x40) & 0x1f;
        uVar22 = *(uint *)((int)auStack_f4 + iVar28 + 0x3c);
        uVar23 = *(uint *)((int)auStack_f4 + iVar28 + 0x40);
        uVar13 = uVar22 << uVar18;
        uVar22 = (uVar22 >> 1) >> (uVar18 ^ 0x1f) | uVar23 << uVar18;
        uVar10 = (ushort)(*(int *)((int)auStack_f4 + iVar28 + 0x44) << uVar18) |
                 (ushort)((uVar23 >> 1) >> (uVar18 ^ 0x1f));
      }
      else {
        uVar20 = uVar24 ^ 0x3f;
        local_90 = 0;
        uStack_8c = 0;
        local_98 = 0;
        uStack_94 = 0;
        uVar13 = (uVar20 & 0x7f) >> 5;
        uVar22 = uVar20 & 0x1f;
        uVar17 = uVar22 ^ 0x1f;
        uVar11 = auStack_f4[uVar13 + 0x14] >> uVar22 | (auStack_f4[uVar13 + 0x15] << 1) << uVar17;
        uVar27 = auStack_f4[uVar13 + 0x13] >> uVar22 | (auStack_f4[uVar13 + 0x14] << 1) << uVar17;
        bVar3 = (byte)uVar23;
        bVar4 = (byte)(uVar23 >> 8);
        bVar5 = (byte)(uVar23 >> 0x10);
        bVar1 = (byte)(uVar23 >> 0x18);
        uVar16 = uVar11 + (0xfffffffe < uVar27);
        uVar11 = (auStack_f4[uVar13 + 0x15] >> uVar22 | (auStack_f4[uVar13 + 0x16] << 1) << uVar17)
                 + (uint)CARRY4(uVar11,(uint)(0xfffffffe < uVar27));
        uVar22 = uVar16 >> 1 | uVar11 * -0x80000000;
        bVar6 = (byte)uVar18;
        bVar7 = (byte)(uVar18 >> 8);
        bVar8 = (byte)(uVar18 >> 0x10);
        bVar2 = (byte)(uVar18 >> 0x18);
        uVar13 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1
                                          ) << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                       bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                                 bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                               bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                             bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1
                                          ) << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                       bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20;
        if (uVar23 != 0) {
          uVar13 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                            bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                          bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                        bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                            bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                          bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                        bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                           (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                            bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                          bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                        bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
        }
        bVar2 = (byte)(uVar12 >> 0x18);
        bVar1 = (char)bVar2 >> 7;
        bVar3 = (byte)uVar12;
        bVar4 = (byte)(uVar12 >> 8);
        bVar5 = (byte)(uVar12 >> 0x10);
        iVar28 = LZCOUNT((uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                                 bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                               bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                             bVar1 >> 6 & 1) << 1 | bVar1 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        if (uVar12 != 0) {
          iVar28 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                            bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                          bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                        bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                            bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                          bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                        bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
        }
        if (uVar23 == 0 && uVar18 == 0) {
          uVar13 = iVar28 + 0x40;
        }
        uVar13 = ((uint)((uVar16 & 1) != 0) << 0x1f | uVar27 + 1 >> 1) &
                 ~(uint)(uVar13 == (uVar20 & 0x7f));
        uVar10 = (ushort)((uVar11 & 0xffff) >> 1);
      }
      uVar22 = uVar22 | 0x80000000;
      uVar10 = uVar10 + (short)(uVar24 ^ 0x7f) + 0x3fff | (ushort)(uVar12 >> 0x10) & 0x8000;
    }
    break;
  case 4:
    uVar23 = *param_2;
    uVar12 = param_2[1];
    uVar24 = param_2[2];
    uVar18 = param_2[3];
    if ((uVar12 == 0 && uVar18 == 0) && (uVar23 == 0 && uVar24 == 0)) {
      uVar10 = 0;
      uVar22 = 0;
    }
    else {
      uVar13 = (int)uVar18 >> 0x1f;
      uVar27 = uVar23 ^ uVar13;
      uVar11 = uVar12 ^ uVar13;
      local_78[4] = uVar27 - uVar13;
      uVar22 = uVar24 ^ uVar13;
      bVar29 = uVar11 - uVar13 < (uint)(uVar13 <= uVar27);
      local_78[5] = (uVar11 - uVar13) - (uint)(uVar13 > uVar27);
      local_60 = (uVar22 - uVar13) - (uint)(uVar13 >= uVar11 && !bVar29);
      iStack_5c = ((uVar18 ^ uVar13) - uVar13) -
                  (uint)(uVar22 <= uVar13 && (uint)(uVar13 < uVar11 || bVar29) <= uVar22 - uVar13);
      uVar27 = LZCOUNT(local_60) + 0x20;
      if (iStack_5c != 0) {
        uVar27 = LZCOUNT(iStack_5c);
      }
      iVar28 = LZCOUNT(local_78[4]) + 0x20;
      if (local_78[5] != 0) {
        iVar28 = LZCOUNT(local_78[5]);
      }
      if (local_60 == 0 && iStack_5c == 0) {
        uVar27 = iVar28 + 0x40;
      }
      if ((uVar27 ^ 0x7f) < 0x40) {
        local_80 = 0;
        uStack_7c = 0;
        local_88 = 0;
        uStack_84 = 0;
        local_78[0] = local_78[4];
        local_78[1] = local_78[5];
        local_78[2] = local_60;
        iVar28 = -((uVar27 ^ 0x40) >> 3 & 0xc);
        uVar12 = (uVar27 ^ 0x40) & 0x1f;
        uVar22 = *(uint *)((int)auStack_f4 + iVar28 + 0x7c);
        uVar23 = *(uint *)((int)auStack_f4 + iVar28 + 0x80);
        uVar13 = uVar22 << uVar12;
        uVar22 = (uVar22 >> 1) >> (uVar12 ^ 0x1f) | uVar23 << uVar12;
        uVar10 = (ushort)(*(int *)((int)auStack_f4 + iVar28 + 0x84) << uVar12) |
                 (ushort)((uVar23 >> 1) >> (uVar12 ^ 0x1f));
      }
      else {
        uVar17 = uVar27 ^ 0x3f;
        uVar13 = (uVar17 & 0x7f) >> 5;
        local_50 = 0;
        uStack_4c = 0;
        local_58 = 0;
        uStack_54 = 0;
        uVar25 = uVar17 & 0x1f;
        bVar2 = (byte)uVar18;
        bVar3 = (byte)(uVar18 >> 8);
        bVar4 = (byte)(uVar18 >> 0x10);
        bVar1 = (byte)(uVar18 >> 0x18);
        uVar20 = uVar25 ^ 0x1f;
        uVar22 = (auStack_f4[uVar13 + 0x25] << 1) << uVar20 | auStack_f4[uVar13 + 0x24] >> uVar25;
        iVar28 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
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
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        bVar3 = (byte)uVar23;
        bVar4 = (byte)(uVar23 >> 8);
        bVar5 = (byte)(uVar23 >> 0x10);
        bVar1 = (byte)(uVar23 >> 0x18);
        uVar11 = auStack_f4[uVar13 + 0x23] >> uVar25 | (auStack_f4[uVar13 + 0x24] << 1) << uVar20;
        uVar16 = uVar22 + (0xfffffffe < uVar11);
        uVar20 = (auStack_f4[uVar13 + 0x25] >> uVar25 | (auStack_f4[uVar13 + 0x26] << 1) << uVar20)
                 + (uint)CARRY4(uVar22,(uint)(0xfffffffe < uVar11));
        uVar22 = uVar16 >> 1 | uVar20 * -0x80000000;
        bVar6 = (byte)uVar12;
        bVar7 = (byte)(uVar12 >> 8);
        bVar8 = (byte)(uVar12 >> 0x10);
        bVar2 = (byte)(uVar12 >> 0x18);
        uVar13 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1
                                          ) << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                       bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                                 bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                               bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                             bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1
                                          ) << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                       bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20;
        if (uVar23 != 0) {
          uVar13 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                            bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                          bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                        bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                            bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                          bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                        bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                           (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                            bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                          bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                        bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
        }
        bVar2 = (byte)uVar24;
        bVar3 = (byte)(uVar24 >> 8);
        bVar4 = (byte)(uVar24 >> 0x10);
        bVar1 = (byte)(uVar24 >> 0x18);
        if (uVar24 != 0) {
          iVar28 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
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
        if (uVar12 == 0 && uVar23 == 0) {
          uVar13 = iVar28 + 0x40;
        }
        uVar13 = ((uint)((uVar16 & 1) != 0) << 0x1f | uVar11 + 1 >> 1) &
                 ~(uint)(uVar13 == (uVar17 & 0x7f));
        uVar10 = (ushort)((uVar20 & 0xffff) >> 1);
      }
      uVar22 = uVar22 | 0x80000000;
      uVar10 = uVar10 + (short)(uVar27 ^ 0x7f) + 0x3fff | (ushort)(uVar18 >> 0x10) & 0x8000;
    }
    break;
  default:
    iVar28 = uVar12 * 0x10000;
    if (iVar28 == 0) {
      iVar19 = 0;
    }
    else {
      iVar14 = uVar18 - 1;
      iVar19 = 0;
      iVar21 = iVar14;
      do {
        iVar19 = iVar19 + LZCOUNT(param_2[iVar21] ^ (int)param_2[iVar14] >> 0x1f);
        if (param_2[iVar21] != (int)param_2[iVar14] >> 0x1f) break;
        bVar29 = iVar21 != 0;
        iVar21 = iVar21 + -1;
      } while (bVar29);
    }
    uVar22 = (uVar23 * 8 + 1) - iVar19;
    uVar13 = 0;
    if (0x42 < uVar22) {
      uVar13 = uVar22 - 0x43;
    }
    uVar22 = uVar13 >> 5;
    if (uVar22 != 0) {
      iVar19 = uVar22 << 2;
      puVar15 = param_2;
      do {
        if (*puVar15 != 0) {
          uVar22 = 1;
          goto LAB_00423f46;
        }
        iVar19 = iVar19 + -4;
        puVar15 = puVar15 + 1;
      } while (iVar19 != 0);
    }
    uVar22 = (uint)((param_2[uVar22] & ~(-1 << (uVar13 & 0x1f))) != 0);
LAB_00423f46:
    if (iVar28 == 0) {
      param_2 = (uint *)0x1;
    }
    uVar12 = uVar13 >> 3;
    uVar23 = uVar13 & 7;
    bVar1 = *(byte *)((int)param_2 + uVar12 + 8);
    uVar24 = *(uint *)((int)param_2 + uVar12 + 4);
    uVar27 = uVar24 >> uVar23 | ((uint)bVar1 << 1) << (~uVar23 & 0x1f);
    uVar18 = (uint)(bVar1 >> uVar23);
    uVar24 = (uVar24 << 1) << (uVar23 ^ 0x1f) | *(uint *)((int)param_2 + (uVar13 >> 3)) >> uVar23;
    if (5 < uVar23) {
      local_f8 = (uint)*(byte *)((int)param_2 + uVar12 + 9);
      auStack_f4[0] = 0;
      uVar12 = 0x43 - (uVar13 + 3 & 7);
      auStack_f4[1] = 0;
      auStack_f4[2] = 0;
      local_100 = 0;
      uStack_fc = 0;
      local_108 = 0;
      uStack_104 = 0;
      uVar23 = uVar12 & 0x1f;
      iVar28 = -(uVar12 >> 3 & 0xc);
      uVar18 = (*(uint *)((int)auStack_f4 + iVar28) >> 1) >> (uVar23 ^ 0x1f) |
               *(int *)((int)auStack_f4 + iVar28 + 4) << uVar23 | uVar18;
    }
    uVar22 = uVar24 | uVar22;
    local_48 = 0;
    if ((uVar22 == 0 && (uVar18 & 7) == 0) && uVar27 == 0) {
      local_40 = 0;
      local_44 = 0;
    }
    else {
      uVar12 = (int)(uVar18 << 0x1d) >> 0x1f;
      uVar20 = (int)(uVar18 << 0x1d) >> 0x1d ^ uVar12;
      uVar23 = uVar22 ^ uVar12;
      uVar16 = uVar27 ^ uVar12;
      uVar11 = uVar23 - uVar12;
      bVar29 = uVar16 - uVar12 < (uint)(uVar12 <= uVar23);
      iVar19 = (uVar16 - uVar12) - (uint)(uVar12 > uVar23);
      iVar21 = (uVar20 - uVar12) - (uint)(uVar12 >= uVar16 && !bVar29);
      iVar14 = -(uint)(uVar20 <= uVar12 && (uint)(uVar12 < uVar16 || bVar29) <= uVar20 - uVar12) -
               uVar12;
      uVar12 = LZCOUNT(iVar21) + 0x20;
      iVar28 = LZCOUNT(uVar11) + 0x20;
      if (iVar14 != 0) {
        uVar12 = LZCOUNT(iVar14);
      }
      if (iVar19 != 0) {
        iVar28 = LZCOUNT(iVar19);
      }
      if (iVar21 == 0 && iVar14 == 0) {
        uVar12 = iVar28 + 0x40;
      }
      if ((uVar12 ^ 0x7f) < 0x40) {
        local_138[0] = uVar11;
        local_138[1] = iVar19;
        local_138[2] = iVar21;
        iVar28 = -((uVar12 ^ 0x40) >> 3 & 0xc);
        local_48 = (uVar12 ^ 0x40) & 0x1f;
        uVar22 = *(uint *)((int)local_138 + iVar28 + 4);
        uVar10 = (ushort)(*(int *)((int)local_138 + iVar28 + 8) << local_48) |
                 (ushort)((uVar22 >> 1) >> (local_48 ^ 0x1f));
        local_44 = uVar22 << local_48 |
                   (*(uint *)((int)local_138 + iVar28) >> 1) >> (local_48 ^ 0x1f);
        local_48 = *(uint *)((int)local_138 + iVar28) << local_48;
      }
      else {
        local_110 = 0;
        uStack_10c = 0;
        local_118 = 0;
        uStack_114 = 0;
        local_138[4] = uVar11;
        local_138[5] = iVar19;
        iStack_120 = iVar21;
        iStack_11c = iVar14;
        uVar25 = uVar12 ^ 0x3f;
        uVar16 = (uVar25 & 0x7f) >> 5;
        uVar23 = uVar25 & 0x1f;
        uVar26 = uVar23 ^ 0x1f;
        uVar17 = local_138[uVar16 + 5] >> uVar23 | (local_138[uVar16 + 6] << 1) << uVar26;
        uVar11 = local_138[uVar16 + 4] >> uVar23 | (local_138[uVar16 + 5] << 1) << uVar26;
        uVar20 = uVar17 + (0xfffffffe < uVar11);
        bVar2 = (byte)uVar27;
        bVar3 = (byte)(uVar27 >> 8);
        bVar4 = (byte)(uVar27 >> 0x10);
        bVar1 = (byte)(uVar27 >> 0x18);
        uVar23 = (local_138[uVar16 + 6] >> uVar23 | (local_138[uVar16 + 7] << 1) << uVar26) +
                 (uint)CARRY4(uVar17,(uint)(0xfffffffe < uVar11));
        uVar16 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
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
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        bVar2 = (byte)uVar22;
        bVar3 = (byte)(uVar24 >> 8);
        bVar4 = (byte)(uVar24 >> 0x10);
        bVar1 = (byte)(uVar24 >> 0x18);
        if (uVar22 != 0) {
          uVar16 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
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
        bVar1 = (byte)((int)(uVar18 << 0x1d) >> 0x1f);
        iVar28 = LZCOUNT((uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                                 bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                               bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                             bVar1 >> 6 & 1) << 1 | bVar1 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        cVar9 = (char)((uVar18 << 0x1d) >> 0x18);
        bVar1 = cVar9 >> 5;
        bVar2 = cVar9 >> 7;
        if ((uVar18 & 7) != 0) {
          iVar28 = LZCOUNT((uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                            bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                          bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                        bVar1 >> 6 & 1) << 1 | bVar1 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 8 |
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
        }
        if (uVar22 == 0 && uVar27 == 0) {
          uVar16 = iVar28 + 0x40;
        }
        local_44 = uVar20 >> 1 | uVar23 * -0x80000000;
        local_48 = ((uint)((uVar20 & 1) != 0) << 0x1f | uVar11 + 1 >> 1) &
                   ~(uint)(uVar16 == (uVar25 & 0x7f));
        uVar10 = (ushort)((uVar23 & 0xffff) >> 1);
      }
      local_44 = local_44 | 0x80000000;
      local_40 = (short)(uVar12 ^ 0x7f) + uVar10 + 0x3fff | (ushort)((uVar18 & 4) << 0xd);
    }
    FUN_00408b24(&local_38,auStack_f4 + 0x2b,uVar13);
    uVar13 = local_38;
    uVar22 = uStack_34;
    uVar10 = local_30;
  }
  *param_1 = uVar13;
  param_1[1] = uVar22;
  *(ushort *)(param_1 + 2) = uVar10;
  return;
}

