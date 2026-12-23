
/* WARNING: Removing unreachable block (ram,0x01049a8c) */
/* WARNING: Removing unreachable block (ram,0x01049ef4) */
/* WARNING: Removing unreachable block (ram,0x01049f00) */
/* WARNING: Removing unreachable block (ram,0x01049bb0) */
/* WARNING: Removing unreachable block (ram,0x01049ad0) */
/* WARNING: Removing unreachable block (ram,0x01049ae0) */
/* WARNING: Removing unreachable block (ram,0x01049de8) */
/* WARNING: Removing unreachable block (ram,0x01049e0c) */
/* WARNING: Removing unreachable block (ram,0x01049e20) */
/* WARNING: Removing unreachable block (ram,0x01049d0c) */
/* WARNING: Removing unreachable block (ram,0x01049d1c) */
/* WARNING: Removing unreachable block (ram,0x01049b90) */
/* WARNING: Removing unreachable block (ram,0x01049cd8) */
/* WARNING: Removing unreachable block (ram,0x01049b70) */
/* WARNING: Removing unreachable block (ram,0x01049d98) */
/* WARNING: Removing unreachable block (ram,0x01049dbc) */
/* WARNING: Removing unreachable block (ram,0x01049dcc) */
/* WARNING: Removing unreachable block (ram,0x01049cf8) */
/* WARNING: Removing unreachable block (ram,0x01049cbc) */
/* WARNING: Removing unreachable block (ram,0x01049d60) */
/* WARNING: Removing unreachable block (ram,0x01049d70) */
/* WARNING: Removing unreachable block (ram,0x01049d38) */
/* WARNING: Removing unreachable block (ram,0x01049bd0) */
/* WARNING: Removing unreachable block (ram,0x01049be0) */
/* WARNING: Removing unreachable block (ram,0x01049b24) */
/* WARNING: Removing unreachable block (ram,0x01049b34) */
/* WARNING: Removing unreachable block (ram,0x0104a2d4) */
/* WARNING: Removing unreachable block (ram,0x0104a2f8) */
/* WARNING: Heritage AFTER dead removal. Example location: s0xffffffffffffff38 : 0x01049b7c */
/* WARNING: Removing unreachable block (ram,0x0104a340) */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

ulong sqlite3_test_control(int param_1,code *param_2,byte *param_3)

{
  long lVar1;
  uint uVar2;
  ushort uVar3;
  bool bVar4;
  int iVar5;
  ulong uVar6;
  uint *puVar7;
  ____u8 puVar8;
  ____u8 dest;
  ____const_u8 src;
  uint uVar9;
  undefined4 uVar10;
  long lVar11;
  uint uVar12;
  uint uVar13;
  code cVar14;
  undefined8 *puVar15;
  byte bVar16;
  uint uVar17;
  uint uVar18;
  byte *pbVar19;
  byte *pbVar20;
  uint uVar21;
  usize len;
  long lVar22;
  uint *puVar23;
  code *local_c8;
  byte *local_c0;
  byte local_b8;
  int local_b0;
  uint local_6c [3];
  
  if (0x1a < param_1 - 5U) {
    return 0;
  }
  local_c8._0_4_ = (uint)param_2;
  switch(param_1) {
  case 5:
    puVar8 = &sqlite3SavedPrng;
    src = &sqlite3Prng;
    break;
  case 6:
    puVar8 = &sqlite3Prng;
    src = &sqlite3SavedPrng;
    break;
  default:
    return 0;
  case 8:
    puVar7 = (uint *)sqlite3Malloc(0x200);
    if (puVar7 != (uint *)0x0) {
      *puVar7 = (uint)local_c8;
      puVar7[0x7e] = 0;
      puVar7[0x7f] = 0;
      puVar7[0x7c] = 0;
      puVar7[0x7d] = 0;
      puVar7[0x3f] = 0;
      puVar7[0x40] = 0;
      puVar7[0x3d] = 0;
      puVar7[0x3e] = 0;
      puVar7[0x3b] = 0;
      puVar7[0x3c] = 0;
      puVar7[0x39] = 0;
      puVar7[0x3a] = 0;
      puVar7[0x37] = 0;
      puVar7[0x38] = 0;
      puVar7[0x35] = 0;
      puVar7[0x36] = 0;
      puVar7[0x33] = 0;
      puVar7[0x34] = 0;
      puVar7[0x31] = 0;
      puVar7[0x32] = 0;
      puVar7[0x2f] = 0;
      puVar7[0x30] = 0;
      puVar7[0x2d] = 0;
      puVar7[0x2e] = 0;
      puVar7[0x2b] = 0;
      puVar7[0x2c] = 0;
      puVar7[0x29] = 0;
      puVar7[0x2a] = 0;
      puVar7[0x27] = 0;
      puVar7[0x28] = 0;
      puVar7[0x25] = 0;
      puVar7[0x26] = 0;
      puVar7[0x23] = 0;
      puVar7[0x24] = 0;
      puVar7[0x21] = 0;
      puVar7[0x22] = 0;
      puVar7[0x1f] = 0;
      puVar7[0x20] = 0;
      puVar7[0x1d] = 0;
      puVar7[0x1e] = 0;
      puVar7[0x1b] = 0;
      puVar7[0x1c] = 0;
      puVar7[0x19] = 0;
      puVar7[0x1a] = 0;
      puVar7[0x17] = 0;
      puVar7[0x18] = 0;
      puVar7[0x15] = 0;
      puVar7[0x16] = 0;
      puVar7[0x13] = 0;
      puVar7[0x14] = 0;
      puVar7[0x11] = 0;
      puVar7[0x12] = 0;
      puVar7[0xf] = 0;
      puVar7[0x10] = 0;
      puVar7[0xd] = 0;
      puVar7[0xe] = 0;
      puVar7[0xb] = 0;
      puVar7[0xc] = 0;
      puVar7[9] = 0;
      puVar7[10] = 0;
      puVar7[7] = 0;
      puVar7[8] = 0;
      puVar7[5] = 0;
      puVar7[6] = 0;
      puVar7[3] = 0;
      puVar7[4] = 0;
      puVar7[1] = 0;
      puVar7[2] = 0;
      puVar7[0x47] = 0;
      puVar7[0x48] = 0;
      puVar7[0x45] = 0;
      puVar7[0x46] = 0;
      puVar7[0x4b] = 0;
      puVar7[0x4c] = 0;
      puVar7[0x49] = 0;
      puVar7[0x4a] = 0;
      puVar7[0x4f] = 0;
      puVar7[0x50] = 0;
      puVar7[0x4d] = 0;
      puVar7[0x4e] = 0;
      puVar7[0x53] = 0;
      puVar7[0x54] = 0;
      puVar7[0x51] = 0;
      puVar7[0x52] = 0;
      puVar7[0x57] = 0;
      puVar7[0x58] = 0;
      puVar7[0x55] = 0;
      puVar7[0x56] = 0;
      puVar7[0x5b] = 0;
      puVar7[0x5c] = 0;
      puVar7[0x59] = 0;
      puVar7[0x5a] = 0;
      puVar7[0x5f] = 0;
      puVar7[0x60] = 0;
      puVar7[0x5d] = 0;
      puVar7[0x5e] = 0;
      puVar7[99] = 0;
      puVar7[100] = 0;
      puVar7[0x61] = 0;
      puVar7[0x62] = 0;
      puVar7[0x67] = 0;
      puVar7[0x68] = 0;
      puVar7[0x65] = 0;
      puVar7[0x66] = 0;
      puVar7[0x6b] = 0;
      puVar7[0x6c] = 0;
      puVar7[0x69] = 0;
      puVar7[0x6a] = 0;
      puVar7[0x6f] = 0;
      puVar7[0x70] = 0;
      puVar7[0x6d] = 0;
      puVar7[0x6e] = 0;
      puVar7[0x73] = 0;
      puVar7[0x74] = 0;
      puVar7[0x71] = 0;
      puVar7[0x72] = 0;
      puVar7[0x77] = 0;
      puVar7[0x78] = 0;
      puVar7[0x75] = 0;
      puVar7[0x76] = 0;
      puVar7[0x7b] = 0;
      puVar7[0x7c] = 0;
      puVar7[0x79] = 0;
      puVar7[0x7a] = 0;
      puVar7[0x43] = 0;
      puVar7[0x44] = 0;
      puVar7[0x41] = 0;
      puVar7[0x42] = 0;
    }
    iVar5 = (uint)local_c8 + 0xe;
    if (-1 < (int)((uint)local_c8 + 7)) {
      iVar5 = (uint)local_c8 + 7;
    }
    len = (usize)((iVar5 >> 3) + 1);
    puVar8 = (____u8)sqlite3Malloc(len);
    if (puVar8 != (____u8)0x0) {
      fastMemset(puVar8,0,len);
    }
    iVar5 = sqlite3_initialize();
    if (iVar5 != 0) {
      uVar12 = 0xffffffff;
      goto LAB_0104a3d4;
    }
    dest = (____u8)sqlite3Malloc(0x200);
    uVar12 = 0xffffffff;
    if (((puVar7 != (uint *)0x0) && (puVar8 != (____u8)0x0)) && (dest != (____u8)0x0)) {
      lVar22 = 0;
      local_6c[0] = 0;
LAB_01049fb0:
      do {
        puVar23 = (uint *)(local_c0 + lVar22 * 4);
        uVar12 = *puVar23;
        if (uVar12 - 1 < 2 || uVar12 == 5) {
          local_6c[0] = puVar23[2] - 1;
          lVar11 = 4;
          puVar23[2] = puVar23[3] + puVar23[2];
        }
        else {
          if (uVar12 == 0) {
            uVar9 = *puVar7;
            if (uVar9 <= (uint)local_c8) goto LAB_0104a1b4;
            puVar23 = puVar7;
            uVar12 = (uint)local_c8;
            goto LAB_0104a198;
          }
          sqlite3_randomness(4,local_6c);
          lVar11 = 2;
        }
        iVar5 = 0;
        if ((uint)local_c8 != 0) {
          iVar5 = (int)(local_6c[0] & 0x7fffffff) / (int)(uint)local_c8;
        }
        local_6c[0] = (local_6c[0] & 0x7fffffff) - iVar5 * (uint)local_c8;
        uVar9 = puVar23[1];
        uVar13 = uVar9 - 1;
        puVar23[1] = uVar13;
        lVar1 = 0;
        if (uVar13 == 0 || (int)uVar9 < 1) {
          lVar1 = lVar11;
        }
        uVar9 = local_6c[0] + 1 >> 3;
        lVar22 = lVar1 + lVar22;
        bVar16 = (byte)(1 << (ulong)(local_6c[0] + 1 & 7));
        if ((uVar12 & 1) == 0) {
          puVar8[uVar9] = puVar8[uVar9] & (bVar16 ^ 0xff);
          puVar23 = puVar7;
          uVar12 = local_6c[0];
          do {
            uVar9 = puVar23[2];
            if (uVar9 == 0) {
              if (*puVar23 < 0xf81) {
                *(byte *)((long)puVar23 + (ulong)(uVar12 >> 3) + 0x10) =
                     *(byte *)((long)puVar23 + (ulong)(uVar12 >> 3) + 0x10) &
                     ((byte)(1 << (ulong)(uVar12 & 7)) ^ 0xff);
              }
              else {
                memcpyFast(dest,(____const_u8)(puVar23 + 4),0x1f0);
                uVar9 = 0;
                lVar11 = 0;
                puVar23[1] = 0;
                puVar23[6] = 0;
                puVar23[7] = 0;
                puVar23[4] = 0;
                puVar23[5] = 0;
                puVar23[10] = 0;
                puVar23[0xb] = 0;
                puVar23[8] = 0;
                puVar23[9] = 0;
                puVar23[0xe] = 0;
                puVar23[0xf] = 0;
                puVar23[0xc] = 0;
                puVar23[0xd] = 0;
                puVar23[0x12] = 0;
                puVar23[0x13] = 0;
                puVar23[0x10] = 0;
                puVar23[0x11] = 0;
                puVar23[0x16] = 0;
                puVar23[0x17] = 0;
                puVar23[0x14] = 0;
                puVar23[0x15] = 0;
                puVar23[0x1a] = 0;
                puVar23[0x1b] = 0;
                puVar23[0x18] = 0;
                puVar23[0x19] = 0;
                puVar23[0x1e] = 0;
                puVar23[0x1f] = 0;
                puVar23[0x1c] = 0;
                puVar23[0x1d] = 0;
                puVar23[0x22] = 0;
                puVar23[0x23] = 0;
                puVar23[0x20] = 0;
                puVar23[0x21] = 0;
                puVar23[0x26] = 0;
                puVar23[0x27] = 0;
                puVar23[0x24] = 0;
                puVar23[0x25] = 0;
                puVar23[0x2a] = 0;
                puVar23[0x2b] = 0;
                puVar23[0x28] = 0;
                puVar23[0x29] = 0;
                puVar23[0x2e] = 0;
                puVar23[0x2f] = 0;
                puVar23[0x2c] = 0;
                puVar23[0x2d] = 0;
                puVar23[0x32] = 0;
                puVar23[0x33] = 0;
                puVar23[0x30] = 0;
                puVar23[0x31] = 0;
                puVar23[0x36] = 0;
                puVar23[0x37] = 0;
                puVar23[0x34] = 0;
                puVar23[0x35] = 0;
                puVar23[0x3a] = 0;
                puVar23[0x3b] = 0;
                puVar23[0x38] = 0;
                puVar23[0x39] = 0;
                puVar23[0x3e] = 0;
                puVar23[0x3f] = 0;
                puVar23[0x3c] = 0;
                puVar23[0x3d] = 0;
                puVar23[0x42] = 0;
                puVar23[0x43] = 0;
                puVar23[0x40] = 0;
                puVar23[0x41] = 0;
                puVar23[0x46] = 0;
                puVar23[0x47] = 0;
                puVar23[0x44] = 0;
                puVar23[0x45] = 0;
                puVar23[0x4a] = 0;
                puVar23[0x4b] = 0;
                puVar23[0x48] = 0;
                puVar23[0x49] = 0;
                puVar23[0x4e] = 0;
                puVar23[0x4f] = 0;
                puVar23[0x4c] = 0;
                puVar23[0x4d] = 0;
                puVar23[0x52] = 0;
                puVar23[0x53] = 0;
                puVar23[0x50] = 0;
                puVar23[0x51] = 0;
                puVar23[0x56] = 0;
                puVar23[0x57] = 0;
                puVar23[0x54] = 0;
                puVar23[0x55] = 0;
                puVar23[0x5a] = 0;
                puVar23[0x5b] = 0;
                puVar23[0x58] = 0;
                puVar23[0x59] = 0;
                puVar23[0x5e] = 0;
                puVar23[0x5f] = 0;
                puVar23[0x5c] = 0;
                puVar23[0x5d] = 0;
                puVar23[0x62] = 0;
                puVar23[99] = 0;
                puVar23[0x60] = 0;
                puVar23[0x61] = 0;
                puVar23[0x66] = 0;
                puVar23[0x67] = 0;
                puVar23[100] = 0;
                puVar23[0x65] = 0;
                puVar23[0x6a] = 0;
                puVar23[0x6b] = 0;
                puVar23[0x68] = 0;
                puVar23[0x69] = 0;
                puVar23[0x6e] = 0;
                puVar23[0x6f] = 0;
                puVar23[0x6c] = 0;
                puVar23[0x6d] = 0;
                puVar23[0x72] = 0;
                puVar23[0x73] = 0;
                puVar23[0x70] = 0;
                puVar23[0x71] = 0;
                puVar23[0x76] = 0;
                puVar23[0x77] = 0;
                puVar23[0x74] = 0;
                puVar23[0x75] = 0;
                puVar23[0x7a] = 0;
                puVar23[0x7b] = 0;
                puVar23[0x78] = 0;
                puVar23[0x79] = 0;
                puVar23[0x7e] = 0;
                puVar23[0x7f] = 0;
                puVar23[0x7c] = 0;
                puVar23[0x7d] = 0;
                do {
                  iVar5 = *(int *)(dest + lVar11 * 4);
                  if ((iVar5 != 0) && (iVar5 != uVar12 + 1)) {
                    uVar9 = uVar9 + 1;
                    puVar23[1] = uVar9;
                    uVar6 = (ulong)((iVar5 - 1U) % 0x7c);
                    uVar13 = puVar23[uVar6 + 4];
                    while (uVar13 != 0) {
                      uVar13 = 0;
                      if ((int)uVar6 + 1U < 0x7c) {
                        uVar13 = (int)uVar6 + 1;
                      }
                      uVar6 = (ulong)uVar13;
                      uVar13 = puVar23[uVar6 + 4];
                    }
                    puVar23[uVar6 + 4] = *(uint *)(dest + lVar11 * 4);
                  }
                  lVar11 = lVar11 + 1;
                } while (lVar11 != 0x7c);
              }
              break;
            }
            uVar13 = 0;
            if (uVar9 != 0) {
              uVar13 = uVar12 / uVar9;
            }
            uVar12 = uVar12 - uVar13 * uVar9;
            puVar23 = *(uint **)(puVar23 + (ulong)uVar13 * 2 + 4);
          } while (puVar23 != (uint *)0x0);
          goto LAB_01049fb0;
        }
        puVar8[uVar9] = puVar8[uVar9] | bVar16;
      } while ((uVar12 == 5) || (iVar5 = sqlite3BitvecSet(puVar7), iVar5 == 0));
      uVar12 = 0xffffffff;
    }
    goto LAB_0104a37c;
  case 9:
    DAT_011186d8 = local_c8;
    if (local_c8 == (code *)0x0) {
      return 0;
    }
    uVar6 = (*local_c8)(0);
    return uVar6;
  case 10:
    sqlite3Hooks_0 = param_2;
    sqlite3Hooks_1 = local_c0;
    return 0;
  case 0xb:
    uVar6 = (ulong)sqlite3PendingByte;
    if ((uint)local_c8 == 0) {
      return uVar6;
    }
    sqlite3PendingByte = (uint)local_c8;
    return uVar6;
  case 0xc:
    return 0;
  case 0xd:
    return (ulong)param_2 & 0xffffffff;
  case 0xf:
    *(undefined4 *)(param_2 + 0x5c) = local_c0._0_4_;
    return 0;
  case 0x11:
    *(uint *)(local_c8 + 0x2c) = *(uint *)(local_c8 + 0x2c) ^ 0x20;
    return 0;
  case 0x12:
    DAT_011186e0 = (uint)local_c8;
    return 0;
  case 0x13:
    DAT_011186e4 = (uint)local_c8;
    return 0;
  case 0x14:
    DAT_01118558 = (uint)local_c8;
    return 0;
  case 0x16:
    return 0x1e212;
  case 0x17:
    return (ulong)(DAT_0111869c == 0);
  case 0x18:
    *(undefined4 *)(param_2 + 0xb8) = local_c0._0_4_;
    return 0;
  case 0x19:
    if (param_3 == (byte *)0x0) {
      cVar14 = (code)0xff;
    }
    else {
      uVar12 = *(int *)(param_2 + 0x28) - 1;
      uVar6 = (ulong)uVar12;
      if (*(int *)(param_2 + 0x28) < 1) {
LAB_01049f1c:
        cVar14 = SUB41(uVar12,0);
      }
      else {
        puVar15 = (undefined8 *)(*(long *)(param_2 + 0x20) + uVar6 * 0x20);
        do {
          uVar12 = (uint)uVar6;
          pbVar19 = (byte *)*puVar15;
          if (pbVar19 != (byte *)0x0) {
            pbVar20 = param_3;
            do {
              bVar16 = *pbVar19;
              if (bVar16 == *pbVar20) {
                if (bVar16 == 0) goto LAB_01049f1c;
              }
              else if (sqlite3UpperToLower[bVar16] != sqlite3UpperToLower[*pbVar20]) break;
              pbVar19 = pbVar19 + 1;
              pbVar20 = pbVar20 + 1;
            } while( true );
          }
          if (uVar12 == 0) {
            pbVar19 = &DAT_01002ed9;
            pbVar20 = param_3;
            do {
              bVar16 = *pbVar19;
              if (bVar16 == *pbVar20) {
                if (bVar16 == 0) {
                  cVar14 = (code)0x0;
                  goto LAB_0104a2cc;
                }
              }
              else if (sqlite3UpperToLower[bVar16] != sqlite3UpperToLower[*pbVar20]) break;
              pbVar19 = pbVar19 + 1;
              pbVar20 = pbVar20 + 1;
            } while( true );
          }
          uVar6 = (ulong)(uVar12 - 1);
          puVar15 = puVar15 + -4;
          cVar14 = (code)0xff;
        } while (0 < (int)uVar12);
      }
    }
LAB_0104a2cc:
    param_2[0xc4] = cVar14;
    cVar14 = (code)(local_b8 & 1);
    param_2[0xc5] = cVar14;
    param_2[0xc6] = (code)((byte)param_2[0xc6] & 0xfd | (char)cVar14 << 1);
    *(int *)(param_2 + 0xc0) = local_b0;
    if (cVar14 != (code)0x0) {
      return 0;
    }
    if (local_b0 == 0) {
      return 0;
    }
    sqlite3ResetAllSchemasOfConnection(param_2);
    return 0;
  case 0x1b:
    uVar3 = *(ushort *)(*(long *)local_c8 + 8);
    if ((uVar3 >> 2 & 1) == 0) {
      return 0;
    }
    *(ushort *)(*(long *)local_c8 + 8) = uVar3 & 0xfffb | 0x20;
    return 0;
  case 0x1c:
    DAT_011186ec = (uint)local_c8;
    if ((local_c0 != (byte *)0x0) && (**(uint **)(*(long *)(local_c0 + 0x20) + 0x18) != 0)) {
      DAT_011186ec = **(uint **)(*(long *)(local_c0 + 0x20) + 0x18);
    }
    uVar6 = sqlite3_initialize(0);
    if ((int)uVar6 == 0) {
      sqlite3Prng = 0;
      return uVar6;
    }
    return 0;
  case 0x1d:
    DAT_01118551 = (char)param_2;
    return 0;
  case 0x1e:
    local_c0[0] = 0;
    local_c0[1] = 0;
    local_c0[2] = 0;
    local_c0[3] = 0;
    local_c0[4] = 0;
    local_c0[5] = 0;
    local_c0[6] = 0;
    local_c0[7] = 0;
    return 0;
  case 0x1f:
    if ((int)(uint)local_c8 < 2) {
      if ((uint)local_c8 != 0) {
        if ((uint)local_c8 == 1) {
          sqlite3SelectTrace = *(undefined4 *)local_c0;
          return 0;
        }
        return 0;
      }
      uVar10 = sqlite3SelectTrace;
    }
    else {
      if ((uint)local_c8 != 2) {
        if ((uint)local_c8 == 3) {
          sqlite3WhereTrace = *(undefined4 *)local_c0;
          return 0;
        }
        return 0;
      }
      uVar10 = sqlite3WhereTrace;
    }
    *(undefined4 *)local_c0 = uVar10;
    return 0;
  }
  memcpyFast(puVar8,src,0x103);
  return 0;
  while( true ) {
    uVar17 = 0;
    if (uVar13 != 0) {
      uVar17 = uVar12 / uVar13;
    }
    uVar12 = uVar12 - uVar17 * uVar13;
    puVar23 = *(uint **)(puVar23 + (ulong)uVar17 * 2 + 4);
    if (puVar23 == (uint *)0x0) break;
LAB_0104a198:
    uVar13 = puVar23[2];
    if (uVar13 == 0) {
      if (*puVar23 < 0xf81) {
        uVar12 = *(byte *)((long)puVar23 + (ulong)(uVar12 >> 3) + 0x10) >> (ulong)(uVar12 & 7) & 1;
        goto LAB_0104a1b8;
      }
      uVar13 = puVar23[(ulong)(uVar12 % 0x7c) + 4];
      if (uVar13 != 0) {
        uVar17 = uVar12 % 0x7c;
        goto LAB_0104a4a8;
      }
      break;
    }
  }
  goto LAB_0104a1b4;
  while( true ) {
    uVar2 = 0;
    if (uVar18 != 0x7b) {
      uVar2 = uVar18 + 1;
    }
    uVar21 = puVar23[(ulong)uVar2 + 4];
    uVar18 = uVar2;
    if (uVar21 == 0) break;
LAB_0104a280:
    if (uVar21 == uVar17 + 1) {
      bVar16 = 1;
      goto LAB_0104a208;
    }
  }
LAB_0104a204:
  bVar16 = 0;
LAB_0104a208:
  if ((puVar8[uVar13 >> 3] >> (ulong)(uVar13 & 7) & 1) != bVar16) {
    uVar12 = uVar13;
    goto LAB_0104a37c;
  }
  bVar4 = uVar13 == (uint)local_c8;
  uVar13 = uVar13 + 1;
  if (bVar4) goto LAB_0104a37c;
  goto LAB_0104a1d8;
  while( true ) {
    uVar21 = 0;
    if (uVar17 != 0x7b) {
      uVar21 = uVar17 + 1;
    }
    uVar13 = puVar23[(ulong)uVar21 + 4];
    uVar17 = uVar21;
    if (uVar13 == 0) break;
LAB_0104a4a8:
    if (uVar13 == uVar12 + 1) {
      uVar12 = 1;
      goto LAB_0104a1b8;
    }
  }
LAB_0104a1b4:
  uVar12 = 0;
LAB_0104a1b8:
  uVar12 = (uVar12 - (uint)local_c8) + uVar9;
  if (0 < (int)(uint)local_c8) {
    uVar13 = 1;
LAB_0104a1d8:
    uVar17 = uVar13 - 1;
    if (uVar17 < uVar9) {
      puVar23 = puVar7;
      do {
        uVar21 = puVar23[2];
        if (uVar21 == 0) {
          if (*puVar23 < 0xf81) {
            bVar16 = *(byte *)((long)puVar23 + (ulong)(uVar17 >> 3) + 0x10) >> (ulong)(uVar17 & 7) &
                     1;
            goto LAB_0104a208;
          }
          uVar21 = puVar23[(ulong)(uVar17 % 0x7c) + 4];
          if (uVar21 != 0) {
            uVar18 = uVar17 % 0x7c;
            goto LAB_0104a280;
          }
          break;
        }
        uVar18 = 0;
        if (uVar21 != 0) {
          uVar18 = uVar17 / uVar21;
        }
        uVar17 = uVar17 - uVar18 * uVar21;
        puVar23 = *(uint **)(puVar23 + (ulong)uVar18 * 2 + 4);
      } while (puVar23 != (uint *)0x0);
    }
    goto LAB_0104a204;
  }
LAB_0104a37c:
  if (dest != (____u8)0x0) {
    if (sqlite3Config != 0) {
      iVar5 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar5;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(dest);
  }
LAB_0104a3d4:
  if (puVar8 != (____u8)0x0) {
    if (sqlite3Config != 0) {
      iVar5 = (*DAT_01118580)(puVar8);
      sqlite3Stat = sqlite3Stat - iVar5;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar8);
  }
  sqlite3BitvecDestroy(puVar7);
  return (ulong)uVar12;
}

