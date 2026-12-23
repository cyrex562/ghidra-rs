
undefined8 FUN_1400a6b60(longlong *param_1,ulonglong *param_2)

{
  longlong lVar1;
  ushort uVar2;
  ushort uVar3;
  ushort uVar4;
  uint uVar5;
  undefined8 *puVar6;
  longlong lVar7;
  ushort *puVar8;
  bool bVar9;
  ulonglong uVar10;
  ulonglong *puVar11;
  short sVar12;
  short sVar13;
  ulonglong *puVar14;
  ulonglong *puVar15;
  undefined8 uVar16;
  longlong lVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ushort *puVar20;
  longlong lVar21;
  ushort uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  int iVar25;
  int iVar26;
  
  if (*(int *)((longlong)param_1 + 0x2c) == 0) {
    if ((undefined2 *)param_1[4] == (undefined2 *)0x0) {
      return 0x65;
    }
    *(undefined2 *)param_1[4] = 0;
    return 0x65;
  }
  puVar6 = (undefined8 *)*param_1;
  lVar21 = *(longlong *)*puVar6;
  *(int *)((longlong)param_1 + 0x2c) = *(int *)((longlong)param_1 + 0x2c) + -1;
  lVar17 = puVar6[0xb];
  uVar10 = param_2[5];
  if (lVar17 != 0 && (uVar10 & 0x200) != 0) {
    do {
      if ((*(char *)(lVar17 + 0x10) == (char)param_2[2]) &&
         (uVar5 = *(uint *)(lVar17 + 0x28), (uVar5 & 0x200) != 0)) {
        uVar24 = (ulonglong)*(ushort *)(lVar17 + 0x2c);
        uVar2 = *(ushort *)(lVar17 + 0x2e);
        iVar25 = (uint)*(ushort *)(lVar17 + 0x2c) - (uint)uVar2;
        uVar23 = (ulonglong)*(ushort *)((longlong)param_2 + 0x2c);
        uVar3 = *(ushort *)((longlong)param_2 + 0x2e);
        iVar26 = (uint)*(ushort *)((longlong)param_2 + 0x2c) - (uint)uVar3;
        if (iVar25 < iVar26) {
          sVar13 = *(short *)(lVar17 + 0x14);
          sVar12 = *(short *)((longlong)param_2 + 0x14);
          if (sVar12 < sVar13) {
            if ((uVar3 <= uVar2) &&
               (*(short *)(lVar17 + 0x16) <= *(short *)((longlong)param_2 + 0x16)))
            goto LAB_1400a6c85;
            goto LAB_1400a6cf0;
          }
          if (uVar2 < uVar3) goto LAB_1400a6cf0;
LAB_1400a6c85:
          if (uVar24 != 0) {
            uVar19 = uVar24;
            do {
              lVar7 = *(longlong *)(*(longlong *)(lVar17 + 0x38) + -8 + uVar19 * 8);
              if (lVar7 != 0) {
                uVar18 = uVar23;
                do {
                  if ((longlong)uVar18 < 1) goto LAB_1400a6cf0;
                  lVar1 = uVar18 * 8;
                  uVar18 = uVar18 - 1;
                } while (*(longlong *)((param_2[7] - 8) + lVar1) != lVar7);
              }
              bVar9 = 1 < (longlong)uVar19;
              uVar19 = uVar19 - 1;
            } while (bVar9);
          }
          if (((uVar10 & 0x40) == 0) && ((uVar5 & 0x40) != 0)) goto LAB_1400a6cf0;
          if (sVar13 < sVar12) {
            sVar12 = sVar13;
          }
          *(short *)((longlong)param_2 + 0x14) = sVar12;
          sVar13 = *(short *)(lVar17 + 0x16) + -1;
          if (*(short *)((longlong)param_2 + 0x16) < *(short *)(lVar17 + 0x16)) {
            sVar13 = *(short *)((longlong)param_2 + 0x16);
          }
LAB_1400a6c07:
          *(short *)((longlong)param_2 + 0x16) = sVar13;
        }
        else {
LAB_1400a6cf0:
          if (iVar26 < iVar25) {
            sVar13 = *(short *)((longlong)param_2 + 0x14);
            sVar12 = *(short *)(lVar17 + 0x14);
            if (sVar12 < sVar13) {
              if ((uVar2 <= uVar3) &&
                 (*(short *)((longlong)param_2 + 0x16) <= *(short *)(lVar17 + 0x16))) {
LAB_1400a6d2c:
                if (uVar23 != 0) {
                  do {
                    lVar7 = *(longlong *)((param_2[7] - 8) + uVar23 * 8);
                    if (lVar7 != 0) {
                      uVar19 = uVar24;
                      do {
                        if ((longlong)uVar19 < 1) goto LAB_1400a6c10;
                        lVar1 = uVar19 * 8;
                        uVar19 = uVar19 - 1;
                      } while (*(longlong *)(*(longlong *)(lVar17 + 0x38) + -8 + lVar1) != lVar7);
                    }
                    bVar9 = 1 < (longlong)uVar23;
                    uVar23 = uVar23 - 1;
                  } while (bVar9);
                }
                if (((uVar10 & 0x40) == 0) || ((uVar5 & 0x40) != 0)) {
                  if (sVar13 < sVar12) {
                    sVar13 = sVar12;
                  }
                  *(short *)((longlong)param_2 + 0x14) = sVar13;
                  sVar13 = *(short *)(lVar17 + 0x16) + 1;
                  if (*(short *)(lVar17 + 0x16) < *(short *)((longlong)param_2 + 0x16)) {
                    sVar13 = *(short *)((longlong)param_2 + 0x16);
                  }
                  goto LAB_1400a6c07;
                }
              }
            }
            else if (uVar2 <= uVar3) goto LAB_1400a6d2c;
          }
        }
      }
LAB_1400a6c10:
      lVar17 = *(longlong *)(lVar17 + 0x40);
    } while (lVar17 != 0);
  }
  puVar8 = (ushort *)param_1[4];
  if (puVar8 == (ushort *)0x0) {
    puVar14 = FUN_1400a7180(puVar6 + 0xb,param_2);
    if (puVar14 == (ulonglong *)0x0) {
      return 0;
    }
    puVar15 = (ulonglong *)*puVar14;
    if (puVar15 == (ulonglong *)0x0) {
      puVar15 = FUN_14001cfd0(lVar21,0x60);
      *puVar14 = (ulonglong)puVar15;
      if (puVar15 == (ulonglong *)0x0) {
        return 7;
      }
      puVar15[7] = (ulonglong)(puVar15 + 9);
      *(undefined2 *)((longlong)puVar15 + 0x2c) = 0;
      *(undefined2 *)(puVar15 + 6) = 3;
      *(undefined4 *)(puVar15 + 5) = 0;
      puVar15[8] = 0;
    }
    else if (puVar15[8] != 0) {
      puVar14 = puVar15 + 8;
      do {
        puVar14 = FUN_1400a7180(puVar14,param_2);
        if ((puVar14 == (ulonglong *)0x0) ||
           (puVar6 = (undefined8 *)*puVar14, puVar6 == (undefined8 *)0x0)) break;
        *puVar14 = puVar6[8];
        FUN_1400a62f0(lVar21,(longlong)puVar6);
        if (lVar21 == 0) {
LAB_1400a6f00:
          if (DAT_14011ca28 != 0) {
            iVar25 = (*DAT_14011ca60)(puVar6);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar25;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar6);
        }
        else if (*(longlong *)(lVar21 + 0x300) == 0) {
          if (*(undefined8 **)(lVar21 + 0x1f0) <= puVar6) goto LAB_1400a6f00;
          if (puVar6 < *(undefined8 **)(lVar21 + 0x1e0)) {
            if (puVar6 < *(undefined8 **)(lVar21 + 0x1e8)) goto LAB_1400a6f00;
            *puVar6 = *(undefined8 *)(lVar21 + 0x1c8);
            *(undefined8 **)(lVar21 + 0x1c8) = puVar6;
          }
          else {
            *puVar6 = *(undefined8 *)(lVar21 + 0x1d8);
            *(undefined8 **)(lVar21 + 0x1d8) = puVar6;
          }
        }
        else {
          FUN_14001cf80(lVar21,(ulonglong)puVar6);
        }
      } while (*puVar14 != 0);
    }
    FUN_1400a7260(lVar21,(longlong)puVar15);
    uVar16 = FUN_1400a63d0(lVar21,(longlong)puVar15,(uint)*(ushort *)((longlong)param_2 + 0x2c));
    if ((int)uVar16 == 0) {
      uVar10 = *param_2;
      uVar23 = param_2[1];
      uVar24 = param_2[2];
      uVar19 = param_2[3];
      uVar18 = param_2[5];
      puVar15[4] = param_2[4];
      puVar15[5] = uVar18;
      puVar15[2] = uVar24;
      puVar15[3] = uVar19;
      *puVar15 = uVar10;
      puVar15[1] = uVar23;
      FUN_1400d2d90((undefined8 *)puVar15[7],(undefined8 *)param_2[7],
                    (ulonglong)*(ushort *)((longlong)puVar15 + 0x2c) << 3);
      if ((param_2[5] & 0x400) == 0) {
        uVar16 = 0;
        if ((param_2[5] & 0x4000) != 0) {
          param_2[4] = 0;
        }
      }
      else {
        *(undefined1 *)((longlong)param_2 + 0x1c) = 0;
        uVar16 = 0;
      }
    }
    else {
      puVar15[4] = 0;
      puVar15[5] = 0;
      puVar15[2] = 0;
      puVar15[3] = 0;
      *puVar15 = 0;
      puVar15[1] = 0;
      uVar16 = 7;
    }
    if ((*(byte *)((longlong)puVar15 + 0x29) & 4) != 0) {
      return uVar16;
    }
    if (puVar15[4] == 0) {
      return uVar16;
    }
    if ((~*(uint *)(puVar15[4] + 100) & 3) == 0) {
      puVar15[4] = 0;
      return uVar16;
    }
    return uVar16;
  }
  if (*(short *)((longlong)param_2 + 0x2c) == 0) {
    return 0;
  }
  uVar10 = *param_2;
  uVar2 = *(ushort *)((longlong)param_2 + 0x14);
  uVar3 = *(ushort *)((longlong)param_2 + 0x16);
  uVar4 = *puVar8;
  puVar14 = (ulonglong *)(puVar8 + 4);
  if ((ulonglong)uVar4 != 0) {
    puVar15 = puVar14;
    uVar22 = uVar4;
    do {
      if (((short)uVar2 <= (short)(ushort)puVar15[1]) && ((uVar10 & ~*puVar15) == 0))
      goto LAB_1400a6f87;
      if (((short)(ushort)puVar15[1] <= (short)uVar2) && ((*puVar15 & ~uVar10) == 0)) {
        return 0;
      }
      puVar15 = puVar15 + 2;
      uVar22 = uVar22 - 1;
    } while (uVar22 != 0);
    if (2 < uVar4) {
      uVar23 = (ulonglong)uVar4 - 1;
      uVar24 = (ulonglong)((uint)uVar23 & 3);
      lVar21 = 1;
      if ((ushort)(uVar4 - 2) < 3) {
LAB_1400a712d:
        puVar15 = (ulonglong *)(puVar8 + lVar21 * 8 + 4);
        do {
          puVar11 = puVar15;
          if ((short)(ushort)puVar14[1] <= (short)(ushort)puVar15[1]) {
            puVar11 = puVar14;
          }
          puVar14 = puVar11;
          puVar15 = puVar15 + 2;
          uVar24 = uVar24 - 1;
        } while (uVar24 != 0);
      }
      else {
        puVar20 = puVar8;
        do {
          if ((short)puVar20[0x10] < (short)(ushort)puVar14[1]) {
            puVar14 = (ulonglong *)(puVar20 + 0xc);
          }
          if ((short)puVar20[0x18] < (short)(ushort)puVar14[1]) {
            puVar14 = (ulonglong *)(puVar20 + 0x14);
          }
          if ((short)puVar20[0x20] < (short)(ushort)puVar14[1]) {
            puVar14 = (ulonglong *)(puVar20 + 0x1c);
          }
          if ((short)puVar20[0x28] < (short)(ushort)puVar14[1]) {
            puVar14 = (ulonglong *)(puVar20 + 0x24);
          }
          puVar20 = puVar20 + 0x20;
          lVar17 = lVar21 - (uVar23 & 0xfffffffffffffffc);
          lVar21 = lVar21 + 4;
        } while (lVar17 != -3);
        if (uVar24 != 0) goto LAB_1400a712d;
      }
      puVar15 = puVar14;
      if ((short)(ushort)puVar14[1] <= (short)uVar2) {
        return 0;
      }
      goto LAB_1400a6f87;
    }
  }
  *puVar8 = uVar4 + 1;
  puVar8[(ulonglong)uVar4 * 8 + 9] = uVar3;
  puVar15 = puVar14 + (ulonglong)uVar4 * 2;
LAB_1400a6f87:
  *puVar15 = uVar10;
  *(ushort *)(puVar15 + 1) = uVar2;
  if ((short)uVar3 < (short)*(ushort *)((longlong)puVar15 + 10)) {
    *(ushort *)((longlong)puVar15 + 10) = uVar3;
  }
  return 0;
}

