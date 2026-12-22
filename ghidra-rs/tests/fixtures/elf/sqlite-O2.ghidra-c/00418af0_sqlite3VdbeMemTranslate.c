
undefined8 sqlite3VdbeMemTranslate(long param_1,char param_2)

{
  ushort *puVar1;
  undefined1 auVar2 [16];
  undefined1 uVar3;
  ushort uVar4;
  undefined1 (*pauVar5) [16];
  undefined1 *puVar6;
  ushort uVar7;
  int iVar8;
  undefined4 uVar9;
  byte *pbVar10;
  undefined1 (*pauVar11) [16];
  undefined1 (*pauVar12) [16];
  ushort *puVar13;
  byte bVar14;
  ulong uVar15;
  ulong uVar16;
  uint uVar17;
  ushort *puVar18;
  byte bVar19;
  byte *pbVar20;
  byte *pbVar21;
  long lVar22;
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  
  if (*(char *)(param_1 + 10) == '\x01') {
    if (param_2 == '\x01') goto LAB_00418b13;
    lVar22 = (long)*(int *)(param_1 + 0xc);
    puVar13 = *(ushort **)(param_1 + 0x10);
    if (*(long *)(param_1 + 0x28) == 0) goto LAB_00418e0e;
LAB_00418b3b:
    pbVar10 = (byte *)sqlite3DbMallocRawNN();
  }
  else {
    if (param_2 != '\x01') {
      iVar8 = sqlite3VdbeMemMakeWriteable();
      if (iVar8 != 0) {
        return 7;
      }
      pauVar5 = *(undefined1 (**) [16])(param_1 + 0x10);
      uVar15 = (long)*(int *)(param_1 + 0xc) & 0xfffffffffffffffe;
      if (pauVar5 < (undefined1 (*) [16])(*pauVar5 + uVar15)) {
        uVar16 = uVar15 - 1;
        pauVar11 = pauVar5;
        if (0xd < uVar16) {
          uVar16 = (uVar16 >> 1) + 1;
          do {
            auVar2 = *pauVar11;
            pauVar12 = pauVar11 + 1;
            auVar23 = psllw(auVar2,8);
            auVar24._0_2_ = auVar2._0_2_ >> 8;
            auVar24._2_2_ = auVar2._2_2_ >> 8;
            auVar24._4_2_ = auVar2._4_2_ >> 8;
            auVar24._6_2_ = auVar2._6_2_ >> 8;
            auVar24._8_2_ = auVar2._8_2_ >> 8;
            auVar24._10_2_ = auVar2._10_2_ >> 8;
            auVar24._12_2_ = auVar2._12_2_ >> 8;
            auVar24._14_2_ = auVar2._14_2_ >> 8;
            *pauVar11 = auVar24 | auVar23;
            pauVar11 = pauVar12;
          } while (pauVar12 != pauVar5 + (uVar16 >> 3));
          if ((uVar16 & 7) == 0) goto LAB_00418d56;
          pauVar11 = (undefined1 (*) [16])(*pauVar5 + (uVar16 & 0xfffffffffffffff8) * 2);
        }
        do {
          uVar3 = (*pauVar11)[0];
          puVar6 = *pauVar11;
          (*pauVar11)[0] = (*pauVar11)[1];
          (*pauVar11)[1] = uVar3;
          pauVar11 = (undefined1 (*) [16])(puVar6 + 2);
        } while ((undefined1 (*) [16])(puVar6 + 2) < (undefined1 (*) [16])(*pauVar5 + uVar15));
      }
LAB_00418d56:
      *(char *)(param_1 + 10) = param_2;
      return 0;
    }
LAB_00418b13:
    puVar13 = *(ushort **)(param_1 + 0x10);
    uVar17 = *(uint *)(param_1 + 0xc) & 0xfffffffe;
    lVar22 = (long)(int)uVar17;
    *(uint *)(param_1 + 0xc) = uVar17;
    if (*(long *)(param_1 + 0x28) != 0) goto LAB_00418b3b;
LAB_00418e0e:
    pbVar10 = (byte *)sqlite3Malloc();
  }
  if (pbVar10 == (byte *)0x0) {
    return 7;
  }
  puVar1 = (ushort *)((long)puVar13 + lVar22);
  if (*(char *)(param_1 + 10) == '\x01') {
    if (param_2 == '\x02') {
      if (puVar13 < puVar1) {
        pbVar20 = pbVar10;
        while( true ) {
          bVar14 = (byte)*puVar13;
          uVar17 = (uint)bVar14;
          puVar13 = (ushort *)((long)puVar13 + 1);
          bVar19 = 0;
          if (bVar14 < 0xc0) goto LAB_00418f80;
          uVar17 = (uint)(byte)sqlite3Utf8Trans1[bVar14 - 0xc0];
          if (puVar1 == puVar13) break;
          do {
            uVar4 = *puVar13;
            if (((byte)uVar4 & 0xc0) != 0x80) break;
            puVar13 = (ushort *)((long)puVar13 + 1);
            uVar17 = uVar17 * 0x40 + ((byte)uVar4 & 0x3f);
          } while (puVar1 != puVar13);
          if (((uVar17 < 0x80) || ((uVar17 & 0xfffff800) == 0xd800)) ||
             ((uVar17 & 0xfffffffe) == 0xfffe)) {
            bVar19 = 0xff;
            uVar17 = 0xfffffffd;
LAB_00418f80:
            bVar14 = (byte)uVar17;
            pbVar21 = pbVar20 + 2;
          }
          else {
            bVar19 = (byte)(uVar17 >> 8);
            if (uVar17 < 0x10000) goto LAB_00418f80;
            pbVar20[2] = (byte)uVar17;
            pbVar21 = pbVar20 + 4;
            pbVar20[3] = (bVar19 & 3) - 0x24;
            bVar14 = (byte)(uVar17 >> 10) & 0x3f | (byte)(uVar17 - 0x10000 >> 10) & 0xc0;
            bVar19 = ((byte)(uVar17 - 0x10000 >> 0x12) & 3) - 0x28;
          }
          *pbVar20 = bVar14;
          pbVar20[1] = bVar19;
          if (puVar1 <= puVar13) goto LAB_004190b0;
          pbVar20 = pbVar21;
        }
        pbVar21 = pbVar20 + 2;
        if (uVar17 < 0x80) {
          pbVar20[0] = 0xfd;
          pbVar20[1] = 0xff;
        }
        else {
          *pbVar20 = sqlite3Utf8Trans1[bVar14 - 0xc0];
          pbVar20[1] = 0;
        }
        goto LAB_004190b0;
      }
LAB_004191f7:
      iVar8 = 0;
      pbVar21 = pbVar10;
    }
    else {
      pbVar20 = pbVar10;
      if (puVar1 <= puVar13) goto LAB_004191f7;
      while( true ) {
        bVar14 = (byte)*puVar13;
        uVar17 = (uint)bVar14;
        puVar13 = (ushort *)((long)puVar13 + 1);
        bVar19 = 0;
        if (bVar14 < 0xc0) goto LAB_00418e80;
        bVar14 = sqlite3Utf8Trans1[bVar14 - 0xc0];
        uVar17 = (uint)bVar14;
        if (puVar1 == puVar13) break;
        do {
          uVar4 = *puVar13;
          if (((byte)uVar4 & 0xc0) != 0x80) break;
          puVar13 = (ushort *)((long)puVar13 + 1);
          uVar17 = uVar17 * 0x40 + ((byte)uVar4 & 0x3f);
        } while (puVar1 != puVar13);
        if (((uVar17 < 0x80) || ((uVar17 & 0xfffff800) == 0xd800)) ||
           ((uVar17 & 0xfffffffe) == 0xfffe)) {
          uVar17 = 0xfffffffd;
          bVar19 = 0xff;
LAB_00418e80:
          bVar14 = (byte)uVar17;
          pbVar21 = pbVar20 + 2;
        }
        else {
          bVar19 = (byte)(uVar17 >> 8);
          if (uVar17 < 0x10000) goto LAB_00418e80;
          pbVar20[3] = (byte)uVar17;
          pbVar20[2] = (bVar19 & 3) - 0x24;
          pbVar21 = pbVar20 + 4;
          bVar14 = (byte)(uVar17 >> 10) & 0x3f | (byte)(uVar17 - 0x10000 >> 10) & 0xc0;
          bVar19 = ((byte)(uVar17 - 0x10000 >> 0x12) & 3) - 0x28;
        }
        *pbVar20 = bVar19;
        pbVar20[1] = bVar14;
        if (puVar1 <= puVar13) goto LAB_004190b0;
        pbVar20 = pbVar21;
      }
      pbVar21 = pbVar20 + 2;
      if (uVar17 < 0x80) {
        pbVar20[0] = 0xff;
        pbVar20[1] = 0xfd;
      }
      else {
        *pbVar20 = 0;
        pbVar20[1] = bVar14;
      }
LAB_004190b0:
      iVar8 = (int)pbVar21 - (int)pbVar10;
    }
    *(int *)(param_1 + 0xc) = iVar8;
    pbVar20 = pbVar21 + 1;
    *pbVar21 = 0;
  }
  else {
    if (*(char *)(param_1 + 10) == '\x02') {
      pbVar21 = pbVar10;
      if (puVar13 < puVar1) {
        do {
          uVar4 = *puVar13;
          puVar18 = puVar13 + 1;
          uVar17 = (uint)uVar4;
          bVar14 = (byte)uVar4;
          if (uVar4 - 0xd800 < 0x800) {
            if (puVar18 < puVar1) {
              puVar18 = puVar13 + 2;
              pbVar20 = pbVar21 + 4;
              uVar17 = (uVar4 & 0x3f) * 0x400 + (puVar13[1] & 0x3ff) +
                       ((uVar17 & 0x3c0) + 0x40) * 0x400;
              *(uint *)pbVar21 =
                   CONCAT13(((byte)uVar17 & 0x3f) + 0x80,
                            CONCAT12(((byte)(uVar17 >> 6) & 0x3f) + 0x80,
                                     CONCAT11(((byte)(uVar17 >> 0xc) & 0x3f) + 0x80,
                                              (char)(uVar17 >> 0x12) + -0x10)));
            }
            else {
LAB_004190ed:
              pbVar20 = pbVar21 + 3;
              pbVar21[2] = (bVar14 & 0x3f) + 0x80;
              *pbVar21 = (byte)(uVar4 >> 0xc) - 0x20;
              pbVar21[1] = ((byte)(uVar4 >> 6) & 0x3f) + 0x80;
            }
          }
          else if (uVar17 < 0x80) {
            *pbVar21 = bVar14;
            pbVar20 = pbVar21 + 1;
          }
          else {
            if (0x7ff < uVar17) goto LAB_004190ed;
            pbVar20 = pbVar21 + 2;
            *pbVar21 = (char)(uVar4 >> 6) - 0x40;
            pbVar21[1] = (bVar14 & 0x3f) + 0x80;
          }
          puVar13 = puVar18;
          pbVar21 = pbVar20;
        } while (puVar18 < puVar1);
        goto LAB_00418bf7;
      }
LAB_004191f0:
      iVar8 = 0;
      pbVar20 = pbVar10;
    }
    else {
      pbVar21 = pbVar10;
      if (puVar1 <= puVar13) goto LAB_004191f0;
      do {
        while( true ) {
          uVar4 = *puVar13;
          puVar18 = puVar13 + 1;
          uVar7 = uVar4 << 8 | uVar4 >> 8;
          uVar17 = (uint)uVar7;
          bVar14 = (byte)(uVar4 >> 8);
          if (0x7ff < uVar17 - 0xd800) break;
          if (puVar18 < puVar1) {
            pbVar20 = pbVar21 + 4;
            puVar18 = puVar13 + 2;
            uVar17 = ((uVar7 & 0x3c0) + 0x40) * 0x400 +
                     (uVar7 & 0x3f) * 0x400 + ((ushort)(puVar13[1] << 8 | puVar13[1] >> 8) & 0x3ff);
            *(uint *)pbVar21 =
                 CONCAT13(((byte)uVar17 & 0x3f) + 0x80,
                          CONCAT12(((byte)(uVar17 >> 6) & 0x3f) + 0x80,
                                   CONCAT11(((byte)(uVar17 >> 0xc) & 0x3f) + 0x80,
                                            (char)(uVar17 >> 0x12) + -0x10)));
          }
          else {
LAB_00418b91:
            pbVar20 = pbVar21 + 3;
            pbVar21[2] = (bVar14 & 0x3f) + 0x80;
            *pbVar21 = ((byte)uVar4 >> 4) - 0x20;
            pbVar21[1] = ((byte)(uVar7 >> 6) & 0x3f) + 0x80;
          }
LAB_00418bbd:
          puVar13 = puVar18;
          pbVar21 = pbVar20;
          if (puVar1 <= puVar18) goto LAB_00418bf7;
        }
        if (0x7f < uVar17) {
          if (0x7ff < uVar17) goto LAB_00418b91;
          pbVar20 = pbVar21 + 2;
          *pbVar21 = (char)(uVar7 >> 6) - 0x40;
          pbVar21[1] = (bVar14 & 0x3f) + 0x80;
          goto LAB_00418bbd;
        }
        *pbVar21 = bVar14;
        pbVar20 = pbVar21 + 1;
        puVar13 = puVar18;
        pbVar21 = pbVar20;
      } while (puVar18 < puVar1);
LAB_00418bf7:
      iVar8 = (int)pbVar20 - (int)pbVar10;
    }
    *(int *)(param_1 + 0xc) = iVar8;
  }
  *pbVar20 = 0;
  uVar4 = *(ushort *)(param_1 + 8);
  if (((uVar4 & 0x2400) != 0) || (*(int *)(param_1 + 0x20) != 0)) {
    vdbeMemClear(param_1);
  }
  lVar22 = *(long *)(param_1 + 0x28);
  *(ushort *)(param_1 + 8) = uVar4 & 0x803d | 0x202;
  *(char *)(param_1 + 10) = param_2;
  *(byte **)(param_1 + 0x10) = pbVar10;
  *(byte **)(param_1 + 0x18) = pbVar10;
  if ((lVar22 == 0) || (*(byte **)(lVar22 + 0x1e8) <= pbVar10)) {
LAB_00418dd0:
    uVar9 = (*DAT_004d9198)(pbVar10);
    *(undefined4 *)(param_1 + 0x20) = uVar9;
  }
  else {
    uVar17 = 0x80;
    if (pbVar10 < *(byte **)(lVar22 + 0x1d8)) {
      if (pbVar10 < *(byte **)(lVar22 + 0x1e0)) goto LAB_00418dd0;
      uVar17 = (uint)*(ushort *)(lVar22 + 0x19e);
    }
    *(uint *)(param_1 + 0x20) = uVar17;
  }
  return 0;
}

