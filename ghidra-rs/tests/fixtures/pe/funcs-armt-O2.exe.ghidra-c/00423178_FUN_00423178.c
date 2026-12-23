
void FUN_00423178(uint *param_1,uint *param_2,uint param_3)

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
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint *puVar17;
  uint uVar18;
  int iVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  int iVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  int iVar29;
  bool bVar30;
  uint local_118 [7];
  int iStack_fc;
  undefined4 local_f8;
  undefined4 uStack_f4;
  undefined4 local_f0;
  undefined4 uStack_ec;
  undefined4 local_e8;
  undefined4 uStack_e4;
  undefined4 local_e0;
  undefined4 uStack_dc;
  uint local_d8;
  uint local_d4 [30];
  int iStack_5c;
  undefined4 local_58;
  undefined4 uStack_54;
  undefined4 local_50;
  undefined4 uStack_4c;
  uint local_48;
  uint uStack_44;
  uint local_40;
  uint uStack_3c;
  uint local_38;
  uint uStack_34;
  uint local_30;
  uint uStack_2c;
  
  uVar11 = 1;
  if ((param_3 != 0) &&
     (uVar11 = 1 << (0x20U - LZCOUNT(((param_3 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff,
     7 < uVar11)) {
    uVar11 = 8;
  }
  uVar20 = (param_3 & 0xffff) >> 3;
  if ((param_3 & 7) != 0) {
    uVar20 = uVar20 + 1;
  }
  uVar10 = (uVar20 + uVar11) - 1 & -uVar11;
  uVar27 = uVar10 & 0xffff;
  uVar18 = uVar27 >> 2;
  uVar11 = 0;
  uVar20 = 0;
  uVar14 = 0;
  uVar28 = 0;
  switch(uVar18) {
  case 0:
    goto switchD_004231dc_caseD_0;
  case 1:
    local_d8 = *param_2;
    if (local_d8 != 0) {
      local_d4[2] = 0;
      bVar30 = (int)local_d8 < 0;
      local_d4[0] = 0;
      local_d4[1] = 0;
      local_e0 = 0;
      uStack_dc = 0;
      local_e8 = 0;
      uStack_e4 = 0;
      if (bVar30) {
        local_d8 = -local_d8;
      }
      uVar11 = 0x70 - (LZCOUNT(local_d8) ^ 0x1fU);
      uVar10 = uVar11 & 0x1f;
      iVar24 = -(uVar11 >> 3 & 0xc);
      uVar11 = *(uint *)((int)local_d4 + iVar24 + 4);
      uVar20 = ((*(int *)((int)local_d4 + iVar24 + 8) << uVar10 | (uVar11 >> 1) >> (uVar10 ^ 0x1f))
               ^ 0x10000) + (LZCOUNT(local_d8) ^ 0x1fU) * 0x10000 + 0x3fff0000;
      if (bVar30) {
        uVar20 = uVar20 | 0x80000000;
      }
      uVar14 = 0;
      uVar11 = (*(uint *)((int)local_d4 + iVar24) >> 1) >> (uVar10 ^ 0x1f) | uVar11 << uVar10;
    }
    goto switchD_004231dc_caseD_0;
  case 2:
    uVar11 = param_2[1];
    if (*param_2 != 0 || uVar11 != 0) {
      local_d4[9] = 0;
      local_d4[10] = 0;
      local_d4[5] = 0;
      local_d4[6] = 0;
      local_d4[3] = 0;
      local_d4[4] = 0;
      uVar20 = (int)uVar11 >> 0x1f;
      uVar14 = *param_2 ^ uVar20;
      local_d4[7] = uVar14 - uVar20;
      local_d4[8] = ((uVar11 ^ uVar20) - uVar20) - (uint)(uVar14 < uVar20);
      uVar20 = LZCOUNT(local_d4[7]) + 0x20;
      if (local_d4[8] != 0) {
        uVar20 = LZCOUNT(local_d4[8]);
      }
      uVar28 = 0x70 - (uVar20 ^ 0x3f);
      iVar24 = -(uVar28 >> 3 & 0xc);
      uVar28 = uVar28 & 0x1f;
      uVar27 = *(uint *)((int)local_d4 + iVar24 + 0x1c);
      uVar23 = *(uint *)((int)local_d4 + iVar24 + 0x20);
      uVar18 = uVar28 ^ 0x1f;
      uVar10 = *(uint *)((int)local_d4 + iVar24 + 0x24);
      uVar14 = uVar27 << uVar28;
      uVar20 = (((uVar10 >> 1) >> uVar18 | *(int *)((int)local_d4 + iVar24 + 0x28) << uVar28) ^
               0x10000) + (uVar20 ^ 0x3f) * 0x10000 + 0x3fff0000;
      if ((int)uVar11 < 0) {
        uVar20 = uVar20 | 0x80000000;
      }
      uVar11 = (uVar23 >> 1) >> uVar18 | uVar10 << uVar28;
      uVar28 = uVar23 << uVar28 | (uVar27 >> 1) >> uVar18;
      goto switchD_004231dc_caseD_0;
    }
    break;
  case 3:
    uVar11 = param_2[2];
    if ((*param_2 != 0 || uVar11 != 0) || param_2[1] != 0) {
      uVar20 = (int)uVar11 >> 0x1f;
      uVar28 = *param_2 ^ uVar20;
      uVar14 = param_2[1] ^ uVar20;
      uVar11 = uVar11 ^ uVar20;
      bVar30 = uVar14 - uVar20 < (uint)(uVar20 <= uVar28);
      local_d4[0x10] = (uVar14 - uVar20) - (uint)(uVar20 > uVar28);
      local_d4[0xd] = 0;
      local_d4[0xe] = 0;
      local_d4[0x11] = (uVar11 - uVar20) - (uint)(uVar20 >= uVar14 && !bVar30);
      local_d4[0xb] = 0;
      local_d4[0xc] = 0;
      local_d4[0x12] =
           -(uint)(uVar11 <= uVar20 && (uint)(uVar20 < uVar14 || bVar30) <= uVar11 - uVar20) -
           uVar20;
      local_d4[0xf] = uVar28 - uVar20;
      uVar10 = LZCOUNT(local_d4[0x11]) + 0x20;
      iVar24 = LZCOUNT(uVar28 - uVar20) + 0x20;
      if (local_d4[0x12] != 0) {
        uVar10 = LZCOUNT(local_d4[0x12]);
      }
      if (local_d4[0x10] != 0) {
        iVar24 = LZCOUNT(local_d4[0x10]);
      }
      if (local_d4[0x12] == 0 && local_d4[0x11] == 0) {
        uVar10 = iVar24 + 0x40;
      }
      uVar18 = 0x70 - (uVar10 ^ 0x7f);
      iVar24 = -(uVar18 >> 3 & 0xc);
      uVar14 = *(uint *)((int)local_d4 + iVar24 + 0x3c);
      uVar28 = *(uint *)((int)local_d4 + iVar24 + 0x40);
      uVar23 = *(uint *)((int)local_d4 + iVar24 + 0x44);
      uVar18 = uVar18 & 0x1f;
      uVar27 = uVar18 ^ 0x1f;
      uVar11 = (uVar28 >> 1) >> uVar27 | uVar23 << uVar18;
      uVar28 = uVar28 << uVar18 | (uVar14 >> 1) >> uVar27;
      uVar14 = uVar14 << uVar18;
      uVar20 = (((uVar23 >> 1) >> uVar27 | *(int *)((int)local_d4 + iVar24 + 0x48) << uVar18) ^
               0x10000) + (uVar10 ^ 0x7f) * 0x10000 + 0x3fff0000 | uVar20 & 0x80000000;
      goto switchD_004231dc_caseD_0;
    }
    break;
  case 4:
    uVar18 = *param_2;
    uVar11 = param_2[1];
    uVar10 = param_2[2];
    uVar20 = param_2[3];
    if ((uVar11 != 0 || uVar20 != 0) || (uVar18 != 0 || uVar10 != 0)) {
      uVar14 = (int)uVar20 >> 0x1f;
      uVar23 = uVar18 ^ uVar14;
      uVar27 = uVar11 ^ uVar14;
      local_d4[0x1b] = uVar23 - uVar14;
      uVar28 = uVar10 ^ uVar14;
      bVar30 = uVar27 - uVar14 < (uint)(uVar14 <= uVar23);
      local_d4[0x1c] = (uVar27 - uVar14) - (uint)(uVar14 > uVar23);
      local_d4[0x1d] = (uVar28 - uVar14) - (uint)(uVar14 >= uVar27 && !bVar30);
      iVar24 = LZCOUNT(local_d4[0x1b]) + 0x20;
      uVar23 = LZCOUNT(local_d4[0x1d]) + 0x20;
      iStack_5c = ((uVar20 ^ uVar14) - uVar14) -
                  (uint)(uVar28 <= uVar14 && (uint)(uVar14 < uVar27 || bVar30) <= uVar28 - uVar14);
      if (iStack_5c != 0) {
        uVar23 = LZCOUNT(iStack_5c);
      }
      if (local_d4[0x1c] != 0) {
        iVar24 = LZCOUNT(local_d4[0x1c]);
      }
      if (local_d4[0x1d] == 0 && iStack_5c == 0) {
        uVar23 = iVar24 + 0x40;
      }
      uVar27 = uVar23 ^ 0x7f;
      if (uVar27 < 0x71) {
        local_d4[0x1a] = iStack_5c;
        local_d4[0x15] = 0;
        local_d4[0x16] = 0;
        local_d4[0x13] = 0;
        local_d4[0x14] = 0;
        local_d4[0x17] = local_d4[0x1b];
        local_d4[0x18] = local_d4[0x1c];
        local_d4[0x19] = local_d4[0x1d];
        iVar24 = -(0x70 - uVar27 >> 3 & 0xc);
        uVar23 = *(uint *)((int)local_d4 + iVar24 + 100);
        uVar10 = 0x70 - uVar27 & 0x1f;
        uVar14 = *(uint *)((int)local_d4 + iVar24 + 0x5c);
        uVar28 = *(uint *)((int)local_d4 + iVar24 + 0x60);
        uVar18 = uVar10 ^ 0x1f;
        uVar11 = (uVar28 >> 1) >> uVar18 | uVar23 << uVar10;
        uVar28 = uVar28 << uVar10 | (uVar14 >> 1) >> uVar18;
        uVar14 = uVar14 << uVar10;
        uVar10 = (*(int *)((int)local_d4 + iVar24 + 0x68) << uVar10 | (uVar23 >> 1) >> uVar18) ^
                 0x10000;
      }
      else {
        uVar23 = 0xe - uVar23;
        uVar14 = (uVar23 & 0x7f) >> 5;
        local_50 = 0;
        uStack_4c = 0;
        local_58 = 0;
        uStack_54 = 0;
        bVar2 = (byte)uVar20;
        bVar3 = (byte)(uVar20 >> 8);
        bVar4 = (byte)(uVar20 >> 0x10);
        bVar1 = (byte)(uVar20 >> 0x18);
        iVar24 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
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
        uVar21 = uVar23 & 0x1f;
        uVar28 = uVar21 ^ 0x1f;
        uVar13 = local_d4[uVar14 + 0x1d] >> uVar21 | (local_d4[uVar14 + 0x1e] << 1) << uVar28;
        uVar26 = (local_d4[uVar14 + 0x1d] << 1) << uVar28 | local_d4[uVar14 + 0x1c] >> uVar21;
        uVar25 = (local_d4[uVar14 + 0x1c] << 1) << uVar28 | local_d4[uVar14 + 0x1b] >> uVar21;
        bVar30 = CARRY4(uVar26,(uint)(0xfffffffe < uVar25));
        uVar26 = uVar26 + (0xfffffffe < uVar25);
        uVar12 = uVar13 + bVar30;
        bVar3 = (byte)uVar18;
        bVar4 = (byte)(uVar18 >> 8);
        bVar5 = (byte)(uVar18 >> 0x10);
        bVar1 = (byte)(uVar18 >> 0x18);
        uVar21 = (local_d4[uVar14 + 0x1e] >> uVar21 ^ 0x20000) + (uint)CARRY4(uVar13,(uint)bVar30);
        bVar6 = (byte)uVar11;
        bVar7 = (byte)(uVar11 >> 8);
        bVar8 = (byte)(uVar11 >> 0x10);
        bVar2 = (byte)(uVar11 >> 0x18);
        uVar14 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1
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
        uVar28 = uVar26 >> 1 | uVar12 * -0x80000000;
        if (uVar18 != 0) {
          uVar14 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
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
        bVar2 = (byte)uVar10;
        bVar3 = (byte)(uVar10 >> 8);
        bVar4 = (byte)(uVar10 >> 0x10);
        bVar1 = (byte)(uVar10 >> 0x18);
        if (uVar10 != 0) {
          iVar24 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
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
        if (uVar18 == 0 && uVar11 == 0) {
          uVar14 = iVar24 + 0x40;
        }
        uVar14 = ((uint)((uVar26 & 1) != 0) << 0x1f | uVar25 + 1 >> 1) &
                 ~(uint)(uVar14 == (uVar23 & 0x7f));
        uVar10 = uVar21 >> 1;
        uVar11 = (uint)((uVar21 & 1) != 0) << 0x1f | uVar12 >> 1;
      }
      uVar20 = uVar20 & 0x80000000 | uVar10 + uVar27 * 0x10000 + 0x3fff0000;
      goto switchD_004231dc_caseD_0;
    }
    break;
  default:
    iVar24 = uVar10 * 0x10000;
    if (iVar24 == 0) {
      iVar19 = 0;
    }
    else {
      iVar15 = uVar18 - 1;
      iVar19 = 0;
      iVar29 = iVar15;
      do {
        iVar19 = iVar19 + LZCOUNT(param_2[iVar29] ^ (int)param_2[iVar15] >> 0x1f);
        if (param_2[iVar29] != (int)param_2[iVar15] >> 0x1f) break;
        bVar30 = iVar29 != 0;
        iVar29 = iVar29 + -1;
      } while (bVar30);
    }
    uVar20 = (uVar27 * 8 + 1) - iVar19;
    uVar11 = 0;
    if (0x73 < uVar20) {
      uVar11 = uVar20 - 0x74;
    }
    uVar20 = uVar11 >> 5;
    if (uVar20 != 0) {
      iVar19 = uVar20 << 2;
      puVar17 = param_2;
      do {
        if (*puVar17 != 0) {
          uVar20 = 1;
          goto LAB_00423530;
        }
        iVar19 = iVar19 + -4;
        puVar17 = puVar17 + 1;
      } while (iVar19 != 0);
    }
    uVar20 = (uint)((param_2[uVar20] & ~(-1 << (uVar11 & 0x1f))) != 0);
LAB_00423530:
    if (iVar24 == 0) {
      param_2 = (uint *)0x1;
    }
    uVar14 = uVar11 >> 3;
    uVar25 = *(uint *)((int)param_2 + uVar14 + 10);
    uVar10 = *(uint *)((int)param_2 + uVar14 + 6);
    uVar23 = *(uint *)((int)param_2 + uVar14 + 2);
    uVar27 = uVar25 << 0x10 | uVar10 >> 0x10;
    uVar28 = uVar11 & 7;
    uVar18 = uVar23 >> 0x10 | uVar10 << 0x10;
    uVar10 = (uVar27 << 1) << (~uVar28 & 0x1f) | uVar18 >> uVar28;
    uVar23 = ((uint)*(ushort *)((int)param_2 + (uVar11 >> 3)) | uVar23 << 0x10) >> uVar28 |
             (uVar18 << 1) << (uVar28 ^ 0x1f);
    uVar18 = (uint)*(byte *)((int)param_2 + uVar14 + 0xe) << 0x10 | uVar25 >> 0x10;
    uVar27 = uVar27 >> uVar28 | (uVar18 << 1) << (uVar28 ^ 0x1f);
    uVar18 = uVar18 >> uVar28;
    if (4 < uVar28) {
      uVar18 = uVar18 | (uint)*(byte *)((int)param_2 + uVar14 + 0xf) << (0x74 - (uVar11 & 3) & 0x17)
      ;
    }
    uVar20 = uVar23 | uVar20;
    if ((uVar20 == 0 && uVar27 == 0) && ((uVar18 & 0xfffff) == 0 && uVar10 == 0)) {
      local_40 = 0;
      uStack_3c = 0;
      local_48 = 0;
      uStack_44 = 0;
    }
    else {
      uVar25 = (int)(uVar18 << 0xc) >> 0xc;
      uVar14 = (int)(uVar18 << 0xc) >> 0x1f;
      uVar12 = uVar20 ^ uVar14;
      uVar21 = uVar10 ^ uVar14;
      uVar26 = uVar12 - uVar14;
      uVar28 = uVar27 ^ uVar14;
      bVar30 = uVar21 - uVar14 < (uint)(uVar14 <= uVar12);
      iVar19 = (uVar21 - uVar14) - (uint)(uVar14 > uVar12);
      iVar29 = (uVar28 - uVar14) - (uint)(uVar14 >= uVar21 && !bVar30);
      iVar24 = ((uVar25 ^ uVar14) - uVar14) -
               (uint)(uVar28 <= uVar14 && (uint)(uVar14 < uVar21 || bVar30) <= uVar28 - uVar14);
      uVar14 = LZCOUNT(iVar29) + 0x20;
      if (iVar24 != 0) {
        uVar14 = LZCOUNT(iVar24);
      }
      iVar15 = LZCOUNT(uVar26) + 0x20;
      if (iVar19 != 0) {
        iVar15 = LZCOUNT(iVar19);
      }
      if (iVar29 == 0 && iVar24 == 0) {
        uVar14 = iVar15 + 0x40;
      }
      uVar28 = uVar14 ^ 0x7f;
      if (uVar28 < 0x71) {
        local_118[1] = iVar19;
        local_118[2] = iVar29;
        local_118[0] = uVar26;
        local_118[3] = iVar24;
        iVar24 = -(0x70 - uVar28 >> 3 & 0xc);
        uVar10 = *(uint *)((int)local_118 + iVar24 + 4);
        uVar14 = *(uint *)((int)local_118 + iVar24 + 8);
        uVar20 = 0x70 - uVar28 & 0x1f;
        uVar27 = uVar20 ^ 0x1f;
        local_40 = (uVar10 >> 1) >> uVar27 | uVar14 << uVar20;
        uStack_44 = uVar10 << uVar20 | (*(uint *)((int)local_118 + iVar24) >> 1) >> uVar27;
        local_48 = *(uint *)((int)local_118 + iVar24) << uVar20;
        uVar20 = ((uVar14 >> 1) >> uVar27 | *(int *)((int)local_118 + iVar24 + 0xc) << uVar20) ^
                 0x10000;
      }
      else {
        local_118[4] = uVar26;
        local_118[5] = iVar19;
        uVar14 = 0xe - uVar14;
        local_118[6] = iVar29;
        iStack_fc = iVar24;
        uVar12 = (uVar14 & 0x7f) >> 5;
        local_f0 = 0;
        uStack_ec = 0;
        local_f8 = 0;
        uStack_f4 = 0;
        uVar13 = uVar14 & 0x1f;
        uVar26 = uVar13 ^ 0x1f;
        uVar21 = (local_118[uVar12 + 7] << 1) << uVar26 | local_118[uVar12 + 6] >> uVar13;
        uVar16 = (local_118[uVar12 + 6] << 1) << uVar26 | local_118[uVar12 + 5] >> uVar13;
        uVar22 = local_118[uVar12 + 4] >> uVar13 | (local_118[uVar12 + 5] << 1) << uVar26;
        bVar30 = CARRY4(uVar16,(uint)(0xfffffffe < uVar22));
        uVar16 = uVar16 + (0xfffffffe < uVar22);
        uVar26 = uVar21 + bVar30;
        uVar12 = (local_118[uVar12 + 7] >> uVar13 ^ 0x20000) + (uint)CARRY4(uVar21,(uint)bVar30);
        uStack_44 = uVar16 >> 1 | uVar26 * -0x80000000;
        bVar3 = (byte)uVar10;
        bVar4 = (byte)(uVar10 >> 8);
        bVar5 = (byte)(uVar10 >> 0x10);
        bVar1 = (byte)(uVar10 >> 0x18);
        bVar6 = (byte)uVar20;
        bVar7 = (byte)(uVar23 >> 8);
        bVar8 = (byte)(uVar23 >> 0x10);
        bVar2 = (byte)(uVar23 >> 0x18);
        uVar23 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        if (uVar20 != 0) {
          uVar23 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 |
                                            bVar6 >> 2 & 1) << 1 | bVar6 >> 3 & 1) << 1 |
                                          bVar6 >> 4 & 1) << 1 | bVar6 >> 5 & 1) << 1 |
                                        bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                            bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                          bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                        bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                            bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                          bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                        bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8 |
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
        }
        bVar3 = (byte)uVar25;
        bVar4 = (byte)(uVar25 >> 8);
        cVar9 = (char)((uVar18 << 0xc) >> 0x18);
        bVar5 = cVar9 >> 4;
        bVar1 = cVar9 >> 7;
        bVar6 = (byte)uVar27;
        bVar7 = (byte)(uVar27 >> 8);
        bVar8 = (byte)(uVar27 >> 0x10);
        bVar2 = (byte)(uVar27 >> 0x18);
        iVar24 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
        if (uVar27 != 0) {
          iVar24 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 |
                                            bVar6 >> 2 & 1) << 1 | bVar6 >> 3 & 1) << 1 |
                                          bVar6 >> 4 & 1) << 1 | bVar6 >> 5 & 1) << 1 |
                                        bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                            bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                          bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                        bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                            bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                          bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                        bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8 |
                           (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
        }
        if (uVar20 == 0 && uVar10 == 0) {
          uVar23 = iVar24 + 0x40;
        }
        uVar20 = uVar12 >> 1;
        local_40 = (uint)((uVar12 & 1) != 0) << 0x1f | uVar26 >> 1;
        local_48 = ((uint)((uVar16 & 1) != 0) << 0x1f | uVar22 + 1 >> 1) &
                   ~(uint)(uVar23 == (uVar14 & 0x7f));
      }
      uStack_3c = uVar20 + uVar28 * 0x10000 + 0x3fff0000 | (int)(uVar18 << 0xc) >> 0xc & 0x80000000U
      ;
    }
    FUN_00408878(&local_38,local_d4 + 0x23,uVar11);
    uVar11 = local_30;
    uVar20 = uStack_2c;
    uVar14 = local_38;
    uVar28 = uStack_34;
    goto switchD_004231dc_caseD_0;
  }
  uVar11 = 0;
  uVar20 = 0;
switchD_004231dc_caseD_0:
  *param_1 = uVar14;
  param_1[1] = uVar28;
  param_1[2] = uVar11;
  param_1[3] = uVar20;
  return;
}

