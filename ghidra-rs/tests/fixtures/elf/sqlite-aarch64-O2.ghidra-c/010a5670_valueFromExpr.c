
/* WARNING: Removing unreachable block (ram,0x010a58cc) */
/* WARNING: Removing unreachable block (ram,0x010a5c6c) */
/* WARNING: Removing unreachable block (ram,0x010a58dc) */
/* WARNING: Removing unreachable block (ram,0x010a5cf0) */
/* WARNING: Removing unreachable block (ram,0x010a58f0) */
/* WARNING: Removing unreachable block (ram,0x010a5cf8) */

undefined4 valueFromExpr(double param_1,byte *param_2,undefined8 param_3,uint param_4,long *param_5)

{
  uint uVar1;
  ulong uVar2;
  long lVar3;
  undefined8 *puVar4;
  char cVar5;
  char cVar6;
  ushort uVar7;
  undefined4 uVar8;
  long lVar9;
  usize uVar10;
  ulong uVar11;
  double dVar12;
  uint uVar13;
  ulong uVar14;
  byte *pbVar15;
  ulong uVar16;
  ulong uVar17;
  ulong uVar18;
  ulong uVar19;
  int iVar20;
  char *pcVar21;
  byte bVar22;
  int iVar23;
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  double dVar28;
  double *local_68;
  
  local_68 = (double *)0x0;
  for (; (bVar22 = *param_2, bVar22 == 0xad || (bVar22 == 0xb4));
      param_2 = *(byte **)(param_2 + 0x10)) {
  }
  if (bVar22 == 0xaf) {
    bVar22 = param_2[2];
  }
  if (bVar22 == 0xac) {
    param_2 = *(byte **)(param_2 + 0x10);
    bVar22 = *param_2;
    if ((bVar22 | 2) != 0x9a) {
      valueFromExpr();
      uVar8 = 0;
      goto LAB_010a5d08;
    }
    pcVar21 = "-";
    iVar23 = -1;
  }
  else {
    if (bVar22 == 0x24) {
      pbVar15 = *(byte **)(param_2 + 8);
      bVar22 = *pbVar15;
      if (bVar22 == 0) {
        iVar23 = 0x43;
      }
      else {
        uVar13 = 0;
        iVar23 = 0x43;
        do {
          pbVar15 = pbVar15 + 1;
          iVar20 = 0x42;
          uVar1 = uVar13 << 8;
          uVar13 = (byte)sqlite3UpperToLower[bVar22] | uVar1;
          if ((int)uVar13 < 0x636c6f62) {
            if (uVar13 == 0x626c6f62) {
              iVar20 = 0x41;
              if ((iVar23 != 0x43) && (iVar23 != 0x45)) goto LAB_010a57ac;
            }
            else if (uVar13 != 0x63686172) {
LAB_010a57ac:
              if (((uVar13 == 0x666c6f61 || uVar13 == 0x7265616c) || uVar13 == 0x646f7562) &&
                 (iVar23 == 0x43)) {
                iVar20 = 0x45;
              }
              else {
                iVar20 = iVar23;
                if (((uint)(byte)sqlite3UpperToLower[bVar22] | uVar1 & 0xffffff) == 0x696e74) {
                  iVar23 = 0x44;
                  break;
                }
              }
            }
          }
          else if ((uVar13 != 0x636c6f62) && (uVar13 != 0x74657874)) goto LAB_010a57ac;
          iVar23 = iVar20;
          bVar22 = *pbVar15;
        } while (bVar22 != 0);
      }
      uVar8 = valueFromExpr(param_1,*(undefined8 *)(param_2 + 0x10),param_3,iVar23,param_5);
      if (*param_5 == 0) {
        return uVar8;
      }
      sqlite3VdbeMemCast(*param_5,iVar23,1);
      applyAffinity(*param_5,param_4,1);
      return uVar8;
    }
    pcVar21 = "";
    iVar23 = 1;
  }
  uVar8 = 0;
  local_68 = (double *)0x0;
  if (bVar22 < 0x99) {
    if (bVar22 != 0x74) {
      if (bVar22 == 0x78) {
        if (param_1 == 0.0) {
          local_68 = (double *)sqlite3Malloc(0x38);
        }
        else {
          local_68 = (double *)sqlite3DbMallocRawNN(param_1,0x38);
        }
        if (local_68 == (double *)0x0) {
          local_68 = (double *)0x0;
          goto LAB_010a5bc8;
        }
        uVar8 = 0;
        local_68[3] = 0.0;
        local_68[2] = 0.0;
        local_68[5] = 0.0;
        local_68[4] = 0.0;
        local_68[5] = param_1;
        local_68[6] = 0.0;
        local_68[1] = 0.0;
        *local_68 = 0.0;
        *(undefined2 *)(local_68 + 1) = 1;
        goto LAB_010a5d08;
      }
      if (bVar22 != 0x98) goto LAB_010a5d08;
    }
LAB_010a5844:
    if (param_1 == 0.0) {
      local_68 = (double *)sqlite3Malloc(0x38);
    }
    else {
      local_68 = (double *)sqlite3DbMallocRawNN(param_1,0x38);
    }
    if (local_68 == (double *)0x0) {
LAB_010a5bc8:
      if ((*(char *)((long)param_1 + 99) == '\0') && (*(char *)((long)param_1 + 100) == '\0')) {
        *(undefined1 *)((long)param_1 + 99) = 1;
        if (0 < *(int *)((long)param_1 + 0xdc)) {
          *(undefined4 *)((long)param_1 + 400) = 1;
        }
        *(undefined2 *)((long)param_1 + 0x19c) = 0;
        *(int *)((long)param_1 + 0x198) = *(int *)((long)param_1 + 0x198) + 1;
        if (*(long *)((long)param_1 + 0x158) != 0) {
          *(undefined4 *)(*(long *)((long)param_1 + 0x158) + 0x18) = 7;
        }
      }
      sqlite3ValueFree(local_68);
      return 7;
    }
    local_68[1] = 0.0;
    *local_68 = 0.0;
    local_68[3] = 0.0;
    local_68[2] = 0.0;
    local_68[5] = 0.0;
    local_68[4] = 0.0;
    *(undefined2 *)(local_68 + 1) = 1;
    local_68[5] = param_1;
    local_68[6] = 0.0;
    if ((param_2[5] >> 2 & 1) == 0) {
      lVar9 = sqlite3MPrintf(param_1,"%s%s",pcVar21,*(undefined8 *)(param_2 + 8));
      if (lVar9 == 0) goto LAB_010a5bc8;
      sqlite3VdbeMemSetStr(local_68,lVar9,0xffffffffffffffff,1,sqlite3OomFault);
    }
    else {
      iVar20 = *(int *)(param_2 + 8);
      *(undefined2 *)(local_68 + 1) = 4;
      *local_68 = (double)((long)iVar23 * (long)iVar20);
    }
    if (((param_4 & 0xff) == 0x41) && ((bVar22 & 0xfd) == 0x98)) {
      uVar7 = *(ushort *)(local_68 + 1);
      if ((uVar7 >> 2 & 1) == 0) {
        if ((uVar7 >> 3 & 1) == 0) {
          if ((uVar7 >> 1 & 1) != 0) {
            applyNumericAffinity(local_68,1);
          }
        }
        else {
          dVar28 = *local_68;
          dVar12 = (double)doubleToInt64(dVar28);
          if ((dVar28 == (double)(long)dVar12) &&
             ((long)dVar12 + 0x7fffffffffffffffU < 0xfffffffffffffffd || dVar12 == NAN)) {
            *local_68 = dVar12;
            *(ushort *)(local_68 + 1) = uVar7 & 0x3e40 | 4;
          }
        }
      }
    }
    else {
      applyAffinity(local_68,param_4,1);
    }
    uVar7 = *(ushort *)(local_68 + 1);
    uVar13 = (uint)uVar7;
    if ((uVar7 & 0x2c) != 0) {
      uVar13 = uVar7 & 0xfffffffd;
      *(short *)(local_68 + 1) = (short)uVar13;
    }
    uVar8 = 0;
    if ((((uint)param_3 & 0xff) == 1) || ((uVar13 >> 1 & 1) == 0)) goto LAB_010a5d08;
    if ((uint)*(byte *)((long)local_68 + 10) != ((uint)param_3 & 0xff)) {
      uVar8 = sqlite3VdbeMemTranslate(local_68);
      goto LAB_010a5d08;
    }
  }
  else if (bVar22 == 0x99) {
    if (param_1 == 0.0) {
      local_68 = (double *)sqlite3Malloc(0x38);
    }
    else {
      local_68 = (double *)sqlite3DbMallocRawNN(param_1,0x38);
    }
    if (local_68 == (double *)0x0) {
      local_68 = (double *)0x0;
      goto LAB_010a5bc8;
    }
    local_68[1] = 0.0;
    *local_68 = 0.0;
    local_68[3] = 0.0;
    local_68[2] = 0.0;
    local_68[5] = 0.0;
    local_68[4] = 0.0;
    *(undefined2 *)(local_68 + 1) = 1;
    local_68[5] = param_1;
    local_68[6] = 0.0;
    lVar9 = *(long *)(param_2 + 8);
    uVar10 = strlen((c_char *)(lVar9 + 2));
    uVar13 = (uint)uVar10 & 0x3fffffff;
    iVar23 = (int)(uVar13 - 1) / 2;
    uVar11 = sqlite3DbMallocRawNN(param_1,iVar23 + 1);
    if (uVar11 != 0) {
      if (uVar13 < 3) {
        uVar17 = 0;
      }
      else {
        uVar14 = (ulong)(uVar13 - 2);
        uVar17 = uVar14;
        if (uVar14 < 3) {
          uVar17 = 2;
        }
        if ((uVar13 - 2 < 0x3f) ||
           ((uVar11 < lVar9 + (uVar14 - 1 & 0xfffffffffffffffe) + 4 &&
            (lVar9 + 2U < uVar11 + (uVar14 - 1 >> 1) + 1)))) {
          uVar16 = 0;
        }
        else {
          uVar18 = 0;
          uVar2 = (uVar17 - 1 >> 1) + 1;
          uVar17 = uVar2 & 0x7fffffffffffffe0;
          uVar16 = uVar17 << 1;
          pbVar15 = (byte *)(lVar9 + 0x22);
          do {
            uVar19 = uVar18 & 0x7fffffffffffffe0;
            uVar18 = uVar18 + 0x20;
            puVar4 = (undefined8 *)(uVar11 + uVar19);
            auVar24[0] = (~-((pbVar15[-0x1f] & 0x40) == 0) & 9U) + pbVar15[-0x1f];
            auVar24[1] = (~-((pbVar15[-0x1d] & 0x40) == 0) & 9U) + pbVar15[-0x1d];
            auVar24[2] = (~-((pbVar15[-0x1b] & 0x40) == 0) & 9U) + pbVar15[-0x1b];
            auVar24[3] = (~-((pbVar15[-0x19] & 0x40) == 0) & 9U) + pbVar15[-0x19];
            auVar24[4] = (~-((pbVar15[-0x17] & 0x40) == 0) & 9U) + pbVar15[-0x17];
            auVar24[5] = (~-((pbVar15[-0x15] & 0x40) == 0) & 9U) + pbVar15[-0x15];
            auVar24[6] = (~-((pbVar15[-0x13] & 0x40) == 0) & 9U) + pbVar15[-0x13];
            auVar24[7] = (~-((pbVar15[-0x11] & 0x40) == 0) & 9U) + pbVar15[-0x11];
            auVar24[8] = (~-((pbVar15[-0xf] & 0x40) == 0) & 9U) + pbVar15[-0xf];
            auVar24[9] = (~-((pbVar15[-0xd] & 0x40) == 0) & 9U) + pbVar15[-0xd];
            auVar24[10] = (~-((pbVar15[-0xb] & 0x40) == 0) & 9U) + pbVar15[-0xb];
            auVar24[0xb] = (~-((pbVar15[-9] & 0x40) == 0) & 9U) + pbVar15[-9];
            auVar24[0xc] = (~-((pbVar15[-7] & 0x40) == 0) & 9U) + pbVar15[-7];
            auVar24[0xd] = (~-((pbVar15[-5] & 0x40) == 0) & 9U) + pbVar15[-5];
            auVar24[0xe] = (~-((pbVar15[-3] & 0x40) == 0) & 9U) + pbVar15[-3];
            auVar24[0xf] = (~-((pbVar15[-1] & 0x40) == 0) & 9U) + pbVar15[-1];
            auVar26[0] = (~-((pbVar15[1] & 0x40) == 0) & 9U) + pbVar15[1];
            auVar26[1] = (~-((pbVar15[3] & 0x40) == 0) & 9U) + pbVar15[3];
            auVar26[2] = (~-((pbVar15[5] & 0x40) == 0) & 9U) + pbVar15[5];
            auVar26[3] = (~-((pbVar15[7] & 0x40) == 0) & 9U) + pbVar15[7];
            auVar26[4] = (~-((pbVar15[9] & 0x40) == 0) & 9U) + pbVar15[9];
            auVar26[5] = (~-((pbVar15[0xb] & 0x40) == 0) & 9U) + pbVar15[0xb];
            auVar26[6] = (~-((pbVar15[0xd] & 0x40) == 0) & 9U) + pbVar15[0xd];
            auVar26[7] = (~-((pbVar15[0xf] & 0x40) == 0) & 9U) + pbVar15[0xf];
            auVar26[8] = (~-((pbVar15[0x11] & 0x40) == 0) & 9U) + pbVar15[0x11];
            auVar26[9] = (~-((pbVar15[0x13] & 0x40) == 0) & 9U) + pbVar15[0x13];
            auVar26[10] = (~-((pbVar15[0x15] & 0x40) == 0) & 9U) + pbVar15[0x15];
            auVar26[0xb] = (~-((pbVar15[0x17] & 0x40) == 0) & 9U) + pbVar15[0x17];
            auVar26[0xc] = (~-((pbVar15[0x19] & 0x40) == 0) & 9U) + pbVar15[0x19];
            auVar26[0xd] = (~-((pbVar15[0x1b] & 0x40) == 0) & 9U) + pbVar15[0x1b];
            auVar26[0xe] = (~-((pbVar15[0x1d] & 0x40) == 0) & 9U) + pbVar15[0x1d];
            auVar26[0xf] = (~-((pbVar15[0x1f] & 0x40) == 0) & 9U) + pbVar15[0x1f];
            auVar25[1] = (~-((pbVar15[-0x1e] & 0x40) == 0) & 9U) + pbVar15[-0x1e];
            auVar25[0] = (~-((pbVar15[-0x20] & 0x40) == 0) & 9U) + pbVar15[-0x20];
            auVar25[2] = (~-((pbVar15[-0x1c] & 0x40) == 0) & 9U) + pbVar15[-0x1c];
            auVar25[3] = (~-((pbVar15[-0x1a] & 0x40) == 0) & 9U) + pbVar15[-0x1a];
            auVar25[4] = (~-((pbVar15[-0x18] & 0x40) == 0) & 9U) + pbVar15[-0x18];
            auVar25[5] = (~-((pbVar15[-0x16] & 0x40) == 0) & 9U) + pbVar15[-0x16];
            auVar25[6] = (~-((pbVar15[-0x14] & 0x40) == 0) & 9U) + pbVar15[-0x14];
            auVar25[7] = (~-((pbVar15[-0x12] & 0x40) == 0) & 9U) + pbVar15[-0x12];
            auVar25[8] = (~-((pbVar15[-0x10] & 0x40) == 0) & 9U) + pbVar15[-0x10];
            auVar25[9] = (~-((pbVar15[-0xe] & 0x40) == 0) & 9U) + pbVar15[-0xe];
            auVar25[10] = (~-((pbVar15[-0xc] & 0x40) == 0) & 9U) + pbVar15[-0xc];
            auVar25[0xb] = (~-((pbVar15[-10] & 0x40) == 0) & 9U) + pbVar15[-10];
            auVar25[0xc] = (~-((pbVar15[-8] & 0x40) == 0) & 9U) + pbVar15[-8];
            auVar25[0xd] = (~-((pbVar15[-6] & 0x40) == 0) & 9U) + pbVar15[-6];
            auVar25[0xe] = (~-((pbVar15[-4] & 0x40) == 0) & 9U) + pbVar15[-4];
            auVar25[0xf] = (~-((pbVar15[-2] & 0x40) == 0) & 9U) + pbVar15[-2];
            auVar25 = NEON_sli(auVar24,auVar25,4,1);
            auVar27[1] = (~-((pbVar15[2] & 0x40) == 0) & 9U) + pbVar15[2];
            auVar27[0] = (~-((*pbVar15 & 0x40) == 0) & 9U) + *pbVar15;
            auVar27[2] = (~-((pbVar15[4] & 0x40) == 0) & 9U) + pbVar15[4];
            auVar27[3] = (~-((pbVar15[6] & 0x40) == 0) & 9U) + pbVar15[6];
            auVar27[4] = (~-((pbVar15[8] & 0x40) == 0) & 9U) + pbVar15[8];
            auVar27[5] = (~-((pbVar15[10] & 0x40) == 0) & 9U) + pbVar15[10];
            auVar27[6] = (~-((pbVar15[0xc] & 0x40) == 0) & 9U) + pbVar15[0xc];
            auVar27[7] = (~-((pbVar15[0xe] & 0x40) == 0) & 9U) + pbVar15[0xe];
            auVar27[8] = (~-((pbVar15[0x10] & 0x40) == 0) & 9U) + pbVar15[0x10];
            auVar27[9] = (~-((pbVar15[0x12] & 0x40) == 0) & 9U) + pbVar15[0x12];
            auVar27[10] = (~-((pbVar15[0x14] & 0x40) == 0) & 9U) + pbVar15[0x14];
            auVar27[0xb] = (~-((pbVar15[0x16] & 0x40) == 0) & 9U) + pbVar15[0x16];
            auVar27[0xc] = (~-((pbVar15[0x18] & 0x40) == 0) & 9U) + pbVar15[0x18];
            auVar27[0xd] = (~-((pbVar15[0x1a] & 0x40) == 0) & 9U) + pbVar15[0x1a];
            auVar27[0xe] = (~-((pbVar15[0x1c] & 0x40) == 0) & 9U) + pbVar15[0x1c];
            auVar27[0xf] = (~-((pbVar15[0x1e] & 0x40) == 0) & 9U) + pbVar15[0x1e];
            auVar27 = NEON_sli(auVar26,auVar27,4,1);
            puVar4[1] = auVar25._8_8_;
            *puVar4 = auVar25._0_8_;
            puVar4[3] = auVar27._8_8_;
            puVar4[2] = auVar27._0_8_;
            pbVar15 = pbVar15 + 0x40;
          } while (uVar17 != uVar18);
          if (uVar2 == uVar17) goto LAB_010a5c8c;
        }
        uVar17 = (uVar16 + 2 >> 1) - 1;
        pbVar15 = (byte *)(uVar11 + (uVar16 >> 1));
        do {
          lVar3 = lVar9 + uVar16;
          uVar16 = uVar16 + 2;
          uVar17 = uVar17 + 1;
          cVar5 = *(char *)(lVar3 + 2);
          cVar6 = *(char *)(lVar3 + 3);
          *pbVar15 = ((byte)((uint)(int)(char)(cVar6 << 1) >> 7) & 0xf9) + cVar6 & 0xf |
                     (((byte)((uint)(int)(char)(cVar5 << 1) >> 7) & 0xf9) + cVar5) * '\x10';
          pbVar15 = pbVar15 + 1;
        } while (uVar16 < uVar14);
      }
LAB_010a5c8c:
      *(undefined1 *)(uVar11 + uVar17) = 0;
    }
    sqlite3VdbeMemSetStr(local_68,uVar11,iVar23,0,sqlite3OomFault);
  }
  else {
    if (bVar22 != 0xa9) {
      if (bVar22 != 0x9a) goto LAB_010a5d08;
      goto LAB_010a5844;
    }
    if (param_1 == 0.0) {
      local_68 = (double *)sqlite3Malloc(0x38);
    }
    else {
      local_68 = (double *)sqlite3DbMallocRawNN(param_1,0x38);
    }
    if (local_68 != (double *)0x0) {
      uVar8 = 0;
      local_68[3] = 0.0;
      local_68[2] = 0.0;
      local_68[5] = 0.0;
      local_68[4] = 0.0;
      local_68[5] = param_1;
      local_68[6] = 0.0;
      local_68[1] = 0.0;
      *local_68 = 0.0;
      *(undefined2 *)(local_68 + 1) = 4;
      *local_68 = (double)(ulong)(*(char *)(*(long *)(param_2 + 8) + 4) == '\0');
      goto LAB_010a5d08;
    }
  }
  uVar8 = 0;
LAB_010a5d08:
  *param_5 = (long)local_68;
  return uVar8;
}

