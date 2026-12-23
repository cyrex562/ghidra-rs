
undefined8 sqlite3VdbeMemTranslate(long param_1,char param_2)

{
  undefined1 *puVar1;
  ushort *puVar2;
  undefined1 uVar3;
  byte bVar4;
  byte bVar5;
  ushort uVar6;
  ushort uVar7;
  int iVar8;
  uint uVar9;
  ushort *puVar10;
  ushort *puVar11;
  ushort *puVar12;
  undefined1 *puVar13;
  ushort *puVar14;
  undefined1 (*pauVar15) [16];
  ulong uVar16;
  long lVar17;
  undefined1 *puVar18;
  ushort *puVar19;
  ulong uVar20;
  uint uVar21;
  ushort *puVar22;
  ulong uVar23;
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  
  if ((param_2 == '\x01') || (*(char *)(param_1 + 10) == '\x01')) {
    iVar8 = *(int *)(param_1 + 0xc);
    uVar23 = (ulong)iVar8;
    if (param_2 == '\x01') {
      iVar8 = (int)(uVar23 & 0xfffffffffffffffe);
      *(int *)(param_1 + 0xc) = iVar8;
      uVar20 = (uVar23 >> 1) << 2 | 1;
      uVar23 = uVar23 & 0xfffffffffffffffe;
    }
    else {
      uVar20 = uVar23 * 2 + 2;
    }
    puVar22 = *(ushort **)(param_1 + 0x10);
    if (*(long *)(param_1 + 0x28) == 0) {
      puVar10 = (ushort *)sqlite3Malloc(uVar20);
    }
    else {
      puVar10 = (ushort *)sqlite3DbMallocRawNN();
    }
    if (puVar10 == (ushort *)0x0) {
      return 7;
    }
    puVar2 = (ushort *)((long)puVar22 + uVar23);
    if (*(char *)(param_1 + 10) == '\x01') {
      puVar12 = puVar10;
      if (param_2 == '\x02') {
        if (0 < iVar8) {
          puVar11 = puVar10;
          puVar14 = puVar22;
          do {
            while( true ) {
              puVar19 = (ushort *)((long)puVar14 + 1);
              uVar9 = (uint)(byte)*puVar14;
              if (0xbf < uVar9) break;
LAB_01062954:
              *puVar11 = (ushort)uVar9;
              puVar12 = puVar11 + 1;
              puVar11 = puVar11 + 1;
              puVar14 = puVar19;
              if (puVar2 <= puVar19) goto LAB_01062c08;
            }
            uVar21 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)uVar9 + 0x60];
            for (; puVar19 != puVar2; puVar19 = (ushort *)((long)puVar19 + 1)) {
              if (((byte)*puVar19 & 0xc0) != 0x80) goto LAB_010629a4;
              uVar21 = (byte)*puVar19 & 0x3f | uVar21 << 6;
            }
            puVar19 = (ushort *)((long)puVar22 + uVar23);
LAB_010629a4:
            uVar9 = 0xfffd;
            if ((((uVar21 >> 1 == 0x7fff) || (uVar21 < 0x80)) || ((uVar21 & 0xfffff800) == 0xd800))
               || (uVar9 = uVar21, uVar21 >> 0x10 == 0)) goto LAB_01062954;
            *(byte *)(puVar11 + 1) = (byte)uVar21;
            puVar12 = puVar11 + 2;
            *(byte *)((long)puVar11 + 1) = (byte)(uVar21 - 0x10000 >> 0x12) & 3 | 0xd8;
            *(byte *)((long)puVar11 + 3) = (byte)(uVar21 >> 8) & 3 | 0xdc;
            *(byte *)puVar11 = (byte)(uVar21 - 0x10000 >> 10) & 0xc0 | (byte)(uVar21 >> 10) & 0x3f;
            puVar11 = puVar12;
            puVar14 = puVar19;
          } while (puVar19 < puVar2);
        }
      }
      else if (0 < iVar8) {
        puVar11 = puVar10;
        puVar14 = puVar22;
        do {
          while( true ) {
            puVar19 = (ushort *)((long)puVar14 + 1);
            uVar9 = (uint)(byte)*puVar14;
            if (0xbf < uVar9) break;
LAB_01062b4c:
            puVar12 = puVar11 + 1;
            *puVar11 = (ushort)(uVar9 >> 8) & 0xff | (ushort)((uVar9 & 0xff00ff) << 8);
            puVar11 = puVar12;
            puVar14 = puVar19;
            if (puVar2 <= puVar19) goto LAB_01062c08;
          }
          uVar21 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)uVar9 + 0x60];
          for (; puVar19 != puVar2; puVar19 = (ushort *)((long)puVar19 + 1)) {
            if (((byte)*puVar19 & 0xc0) != 0x80) goto LAB_01062ba4;
            uVar21 = (byte)*puVar19 & 0x3f | uVar21 << 6;
          }
          puVar19 = (ushort *)((long)puVar22 + uVar23);
LAB_01062ba4:
          uVar9 = 0xfffd;
          if (((uVar21 >> 1 == 0x7fff) || (uVar21 < 0x80)) ||
             (((uVar21 & 0xfffff800) == 0xd800 || (uVar9 = uVar21, uVar21 >> 0x10 == 0))))
          goto LAB_01062b4c;
          *(byte *)((long)puVar11 + 3) = (byte)uVar21;
          *(byte *)puVar11 = (byte)(uVar21 - 0x10000 >> 0x12) & 3 | 0xd8;
          *(byte *)(puVar11 + 1) = (byte)(uVar21 >> 8) & 3 | 0xdc;
          puVar12 = puVar11 + 2;
          *(byte *)((long)puVar11 + 1) =
               (byte)(uVar21 - 0x10000 >> 10) & 0xc0 | (byte)(uVar21 >> 10) & 0x3f;
          puVar11 = puVar12;
          puVar14 = puVar19;
        } while (puVar19 < puVar2);
      }
LAB_01062c08:
      *(int *)(param_1 + 0xc) = (int)puVar12 - (int)puVar10;
      puVar11 = (ushort *)((long)puVar12 + 1);
      *(byte *)puVar12 = 0;
    }
    else {
      puVar11 = puVar10;
      if (*(char *)(param_1 + 10) == '\x02') {
        if (0 < iVar8) {
          puVar12 = puVar10;
          do {
            bVar4 = *(byte *)((long)puVar22 + 1);
            bVar5 = (byte)*puVar22;
            uVar6 = *puVar22;
            puVar14 = puVar22 + 1;
            if ((bVar4 & 0xf8) == 0xd8 && puVar14 < puVar2) {
              uVar7 = puVar22[1];
              bVar4 = *(byte *)((long)puVar22 + 3);
              uVar9 = (uVar6 & 0x3c0) * 0x400 + 0x10000;
              *(byte *)puVar12 = (byte)(uVar9 >> 0x12) | 0xf0;
              *(byte *)((long)puVar12 + 1) =
                   (byte)((uVar9 | (bVar5 & 0x3f) << 10) >> 0xc) & 0x3f | 0x80;
              puVar11 = puVar12 + 2;
              *(byte *)(puVar12 + 1) =
                   (byte)(((uint)(byte)uVar7 | (bVar4 & 3) << 8 | (uint)bVar5 << 10) >> 6) & 0x3f |
                   0x80;
              puVar14 = puVar22 + 2;
              *(byte *)((long)puVar12 + 3) = (byte)uVar7 & 0x3f | 0x80;
            }
            else if (uVar6 < 0x80) {
              puVar11 = (ushort *)((long)puVar12 + 1);
              *(byte *)puVar12 = bVar5;
            }
            else if (bVar4 < 8) {
              puVar11 = puVar12 + 1;
              *(byte *)puVar12 = (byte)(uVar6 >> 6) | 0xc0;
              *(byte *)((long)puVar12 + 1) = bVar5 & 0x3f | 0x80;
            }
            else {
              puVar11 = (ushort *)((long)puVar12 + 3);
              *(byte *)puVar12 = bVar4 >> 4 | 0xe0;
              *(byte *)((long)puVar12 + 1) = (byte)(uVar6 >> 6) & 0x3f | 0x80;
              *(byte *)(puVar12 + 1) = bVar5 & 0x3f | 0x80;
            }
            puVar12 = puVar11;
            puVar22 = puVar14;
          } while (puVar14 < puVar2);
        }
      }
      else if (0 < iVar8) {
        puVar12 = puVar10;
        do {
          bVar4 = (byte)*puVar22;
          bVar5 = *(byte *)((long)puVar22 + 1);
          puVar14 = puVar22 + 1;
          uVar6 = CONCAT11(bVar4,bVar5);
          if ((bVar4 & 0xf8) == 0xd8 && puVar14 < puVar2) {
            bVar4 = *(byte *)((long)puVar22 + 3);
            uVar7 = puVar22[1];
            uVar9 = (uVar6 & 0x3c0) * 0x400 + 0x10000;
            *(byte *)puVar12 = (byte)(uVar9 >> 0x12) | 0xf0;
            *(byte *)((long)puVar12 + 1) =
                 (byte)((uVar9 | (bVar5 & 0x3f) << 10) >> 0xc) & 0x3f | 0x80;
            puVar11 = puVar12 + 2;
            *(byte *)(puVar12 + 1) =
                 (byte)(((uint)bVar4 | ((byte)uVar7 & 3) << 8 | (uint)bVar5 << 10) >> 6) & 0x3f |
                 0x80;
            puVar14 = puVar22 + 2;
            *(byte *)((long)puVar12 + 3) = bVar4 & 0x3f | 0x80;
          }
          else if (uVar6 < 0x80) {
            puVar11 = (ushort *)((long)puVar12 + 1);
            *(byte *)puVar12 = bVar5;
          }
          else if (bVar4 < 8) {
            puVar11 = puVar12 + 1;
            *(byte *)puVar12 = (byte)(uVar6 >> 6) | 0xc0;
            *(byte *)((long)puVar12 + 1) = bVar5 & 0x3f | 0x80;
          }
          else {
            puVar11 = (ushort *)((long)puVar12 + 3);
            *(byte *)puVar12 = bVar4 >> 4 | 0xe0;
            *(byte *)((long)puVar12 + 1) = (byte)(uVar6 >> 6) & 0x3f | 0x80;
            *(byte *)(puVar12 + 1) = bVar5 & 0x3f | 0x80;
          }
          puVar12 = puVar11;
          puVar22 = puVar14;
        } while (puVar14 < puVar2);
      }
      *(int *)(param_1 + 0xc) = (int)puVar11 - (int)puVar10;
    }
    *(byte *)puVar11 = 0;
    uVar6 = *(ushort *)(param_1 + 8);
    if (((uVar6 & 0x2400) != 0) || (*(int *)(param_1 + 0x20) != 0)) {
      vdbeMemClear(param_1);
    }
    lVar17 = *(long *)(param_1 + 0x28);
    *(ushort *)(param_1 + 8) = uVar6 & 0x803f | 0x202;
    *(char *)(param_1 + 10) = param_2;
    *(ushort **)(param_1 + 0x10) = puVar10;
    *(ushort **)(param_1 + 0x18) = puVar10;
    if ((lVar17 != 0) && (puVar10 < *(ushort **)(lVar17 + 0x1e8))) {
      if (*(ushort **)(lVar17 + 0x1d8) <= puVar10) {
        uVar9 = 0x80;
        goto LAB_01062c94;
      }
      if (*(ushort **)(lVar17 + 0x1e0) <= puVar10) {
        uVar9 = (uint)*(ushort *)(lVar17 + 0x19e);
        goto LAB_01062c94;
      }
    }
    uVar9 = (*DAT_01118580)();
LAB_01062c94:
    *(uint *)(param_1 + 0x20) = uVar9;
    return 0;
  }
  iVar8 = sqlite3VdbeMemMakeWriteable(param_1);
  if (iVar8 != 0) {
    return 7;
  }
  if (*(int *)(param_1 + 0xc) < 2) goto LAB_01062d3c;
  puVar13 = *(undefined1 **)(param_1 + 0x10);
  puVar1 = puVar13 + ((long)*(int *)(param_1 + 0xc) & 0xfffffffffffffffe);
  puVar18 = puVar1;
  if (puVar1 <= puVar13 + 2) {
    puVar18 = puVar13 + 2;
  }
  puVar18 = puVar18 + ~(ulong)puVar13;
  if ((undefined1 *)0xd < puVar18) {
    uVar23 = ((ulong)puVar18 >> 1) + 1;
    if (puVar18 < (undefined1 *)0x3e) {
      uVar16 = 0;
    }
    else {
      uVar16 = uVar23 & 0xffffffffffffffe0;
      uVar20 = uVar23 & 0xffffffffffffffe0;
      pauVar15 = (undefined1 (*) [16])(puVar13 + 0x20);
      do {
        uVar20 = uVar20 - 0x20;
        auVar24 = NEON_rev16(pauVar15[-2],1);
        auVar25 = NEON_rev16(pauVar15[-1],1);
        auVar26 = NEON_rev16(*pauVar15,1);
        auVar27 = NEON_rev16(pauVar15[1],1);
        *(long *)(pauVar15[-2] + 8) = auVar24._8_8_;
        *(long *)pauVar15[-2] = auVar24._0_8_;
        *(long *)(pauVar15[-1] + 8) = auVar25._8_8_;
        *(long *)pauVar15[-1] = auVar25._0_8_;
        *(long *)(*pauVar15 + 8) = auVar26._8_8_;
        *(long *)*pauVar15 = auVar26._0_8_;
        *(long *)(pauVar15[1] + 8) = auVar27._8_8_;
        *(long *)pauVar15[1] = auVar27._0_8_;
        pauVar15 = pauVar15 + 4;
      } while (uVar20 != 0);
      if (uVar23 == uVar16) goto LAB_01062d3c;
      if ((uVar23 & 0x18) == 0) {
        puVar13 = puVar13 + uVar16 * 2;
        goto LAB_01062d20;
      }
    }
    uVar20 = uVar23 & 0xfffffffffffffff8;
    lVar17 = uVar16 - uVar20;
    pauVar15 = (undefined1 (*) [16])(puVar13 + uVar16 * 2);
    do {
      lVar17 = lVar17 + 8;
      auVar24 = NEON_rev16(*pauVar15,1);
      *(long *)(*pauVar15 + 8) = auVar24._8_8_;
      *(long *)*pauVar15 = auVar24._0_8_;
      pauVar15 = pauVar15 + 1;
    } while (lVar17 != 0);
    puVar13 = puVar13 + uVar20 * 2;
    if (uVar23 == uVar20) goto LAB_01062d3c;
  }
LAB_01062d20:
  do {
    puVar18 = puVar13 + 2;
    uVar3 = *puVar13;
    *puVar13 = puVar13[1];
    puVar13[1] = uVar3;
    puVar13 = puVar18;
  } while (puVar18 < puVar1);
LAB_01062d3c:
  *(char *)(param_1 + 10) = param_2;
  return 0;
}

