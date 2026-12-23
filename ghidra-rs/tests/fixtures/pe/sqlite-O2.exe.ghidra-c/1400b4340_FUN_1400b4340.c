
undefined8
FUN_1400b4340(longlong *param_1,longlong param_2,longlong param_3,longlong *param_4,
             undefined8 *param_5)

{
  longlong *plVar1;
  undefined4 *puVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  byte bVar10;
  byte bVar11;
  ushort uVar12;
  longlong lVar13;
  longlong lVar14;
  longlong lVar15;
  int iVar16;
  undefined8 *puVar17;
  longlong lVar18;
  longlong lVar19;
  ulonglong uVar20;
  undefined4 *puVar21;
  char *pcVar22;
  uint uVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  longlong lVar26;
  uint uVar27;
  ulonglong uVar28;
  
  uVar23 = *(uint *)(param_3 + 0x28);
  lVar13 = *(longlong *)(param_3 + 0x48);
  if ((longlong)(int)uVar23 == 1) {
    if (-1 < (longlong)*(short *)(param_2 + 0x34)) {
      if (lVar13 == 0) {
        return 0;
      }
      puVar17 = (undefined8 *)0x0;
      lVar26 = 0;
      do {
        bVar10 = *(byte *)(*(longlong *)
                            (*(longlong *)(param_2 + 8) +
                            (longlong)*(short *)(param_2 + 0x34) * 0x18) + lVar26);
        if (bVar10 == *(byte *)(lVar13 + lVar26)) {
          if ((ulonglong)bVar10 == 0) {
            return 0;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar10] != (&DAT_1400fd2b0)[*(byte *)(lVar13 + lVar26)])
        goto LAB_1400b4415;
        lVar26 = lVar26 + 1;
      } while( true );
    }
  }
  else if (param_5 != (undefined8 *)0x0) {
    puVar17 = FUN_14001cfd0(*param_1,(longlong)(int)uVar23 * 4);
    if (puVar17 == (undefined8 *)0x0) {
      return 1;
    }
    *param_5 = puVar17;
    goto LAB_1400b4415;
  }
  puVar17 = (undefined8 *)0x0;
LAB_1400b4415:
  lVar26 = *(longlong *)(param_2 + 0x10);
  if (lVar26 != 0) {
    uVar24 = (ulonglong)uVar23;
    do {
      if (((uVar23 == *(ushort *)(lVar26 + 0x5e)) && (*(char *)(lVar26 + 0x62) != '\0')) &&
         (*(longlong *)(lVar26 + 0x48) == 0)) {
        if (lVar13 == 0) {
          if ((*(uint *)(lVar26 + 100) & 3) == 2) {
            if (puVar17 != (undefined8 *)0x0 && 0 < (int)uVar23) {
              if ((uVar23 < 0x11) ||
                 (puVar17 < (undefined8 *)(uVar24 * 0x10 + param_3 + 0x34) &&
                  param_3 + 0x40U < (longlong)puVar17 + uVar24 * 4)) {
                uVar28 = 0;
              }
              else {
                uVar28 = 8;
                if ((uVar23 & 7) != 0) {
                  uVar28 = (ulonglong)(uVar23 & 7);
                }
                uVar28 = uVar24 - uVar28;
                puVar21 = (undefined4 *)(param_3 + 0xb0);
                uVar20 = 0;
                do {
                  uVar3 = puVar21[-0x10];
                  uVar4 = puVar21[-0x14];
                  uVar5 = puVar21[-0x18];
                  uVar6 = *puVar21;
                  uVar7 = puVar21[-4];
                  uVar8 = puVar21[-8];
                  uVar9 = puVar21[-0xc];
                  puVar2 = (undefined4 *)((longlong)puVar17 + uVar20 * 4);
                  *puVar2 = puVar21[-0x1c];
                  puVar2[1] = uVar5;
                  puVar2[2] = uVar4;
                  puVar2[3] = uVar3;
                  puVar2 = (undefined4 *)((longlong)puVar17 + uVar20 * 4 + 0x10);
                  *puVar2 = uVar9;
                  puVar2[1] = uVar8;
                  puVar2[2] = uVar7;
                  puVar2[3] = uVar6;
                  uVar20 = uVar20 + 8;
                  puVar21 = puVar21 + 0x20;
                } while (uVar28 != uVar20);
              }
              uVar23 = uVar23 - (int)uVar28 & 3;
              uVar20 = uVar28;
              if (uVar23 != 0) {
                uVar25 = 0;
                do {
                  *(undefined4 *)((longlong)puVar17 + uVar20 * 4) =
                       *(undefined4 *)(uVar28 * 0x10 + param_3 + 0x40 + uVar25);
                  uVar20 = uVar20 + 1;
                  uVar25 = uVar25 + 0x10;
                } while (uVar23 << 4 != uVar25);
              }
              if (uVar28 - uVar24 < 0xfffffffffffffffd) {
                puVar21 = (undefined4 *)(uVar20 * 0x10 + param_3 + 0x70);
                do {
                  *(undefined4 *)((longlong)puVar17 + uVar20 * 4) = puVar21[-0xc];
                  *(undefined4 *)((longlong)puVar17 + uVar20 * 4 + 4) = puVar21[-8];
                  *(undefined4 *)((longlong)puVar17 + uVar20 * 4 + 8) = puVar21[-4];
                  *(undefined4 *)((longlong)puVar17 + uVar20 * 4 + 0xc) = *puVar21;
                  uVar20 = uVar20 + 4;
                  puVar21 = puVar21 + 0x10;
                } while (uVar24 != uVar20);
              }
            }
LAB_1400b4829:
            *param_4 = lVar26;
            return 0;
          }
        }
        else {
          if ((int)uVar23 < 1) {
            uVar28 = 0;
          }
          else {
            lVar14 = *(longlong *)(lVar26 + 8);
            uVar28 = 0;
LAB_1400b449b:
            lVar18 = (longlong)*(short *)(lVar14 + uVar28 * 2);
            if (-1 < lVar18) {
              plVar1 = (longlong *)(*(longlong *)(param_2 + 8) + lVar18 * 0x18);
              uVar12 = *(ushort *)(*(longlong *)(param_2 + 8) + 0x12 + lVar18 * 0x18);
              if ((uVar12 & 0x200) == 0) {
                pcVar22 = (char *)0x0;
              }
              else {
                lVar15 = *plVar1;
                lVar19 = FUN_1400d1d60(lVar15);
                lVar18 = lVar15 + lVar19;
                if ((uVar12 & 4) != 0) {
                  lVar18 = FUN_1400d1d60(lVar18 + 1);
                  lVar18 = lVar19 + lVar15 + lVar18 + 1;
                }
                pcVar22 = (char *)(lVar18 + 1);
              }
              if (pcVar22 == (char *)0x0) {
                pcVar22 = "BINARY";
              }
              lVar18 = 0;
              do {
                bVar10 = *(byte *)(*(longlong *)(*(longlong *)(lVar26 + 0x40) + uVar28 * 8) + lVar18
                                  );
                if (bVar10 == pcVar22[lVar18]) {
                  if ((ulonglong)bVar10 == 0) goto code_r0x0001400b4557;
                }
                else if ((&DAT_1400fd2b0)[bVar10] != (&DAT_1400fd2b0)[(byte)pcVar22[lVar18]]) break;
                lVar18 = lVar18 + 1;
              } while( true );
            }
          }
LAB_1400b45f6:
          uVar27 = (uint)uVar28;
joined_r0x0001400b4612:
          if (uVar27 == uVar23) goto LAB_1400b4829;
        }
      }
      lVar26 = *(longlong *)(lVar26 + 0x28);
    } while (lVar26 != 0);
  }
  if (*(char *)((longlong)param_1 + 199) == '\0') {
    FUN_1400117e0(param_1);
  }
  if (puVar17 == (undefined8 *)0x0) {
    return 1;
  }
  lVar13 = *param_1;
  if (lVar13 != 0) {
    if (*(longlong *)(lVar13 + 0x300) != 0) {
      FUN_14001cf80(lVar13,(ulonglong)puVar17);
      return 1;
    }
    if (puVar17 < *(undefined8 **)(lVar13 + 0x1f0)) {
      if (*(undefined8 **)(lVar13 + 0x1e0) <= puVar17) {
        *puVar17 = *(undefined8 *)(lVar13 + 0x1d8);
        *(undefined8 **)(lVar13 + 0x1d8) = puVar17;
        return 1;
      }
      if (*(undefined8 **)(lVar13 + 0x1e8) <= puVar17) {
        *puVar17 = *(undefined8 *)(lVar13 + 0x1c8);
        *(undefined8 **)(lVar13 + 0x1c8) = puVar17;
        return 1;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar16 = (*DAT_14011ca60)(puVar17);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar16;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar17);
  return 1;
code_r0x0001400b4557:
  uVar20 = 0;
LAB_1400b4563:
  lVar18 = 0;
  do {
    bVar10 = *(byte *)(*(longlong *)(param_3 + 0x48 + uVar20 * 0x10) + lVar18);
    bVar11 = *(byte *)(*plVar1 + lVar18);
    if (bVar10 == bVar11) {
      if ((ulonglong)bVar10 == 0) {
        if (puVar17 != (undefined8 *)0x0) {
          *(undefined4 *)((longlong)puVar17 + uVar28 * 4) =
               *(undefined4 *)(param_3 + 0x40U + uVar20 * 0x10);
        }
        if (uVar23 == (uint)uVar20) goto LAB_1400b45f6;
        uVar28 = uVar28 + 1;
        if (uVar28 == uVar24) goto LAB_1400b4829;
        goto LAB_1400b449b;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar10] != (&DAT_1400fd2b0)[bVar11]) break;
    lVar18 = lVar18 + 1;
  } while( true );
  uVar20 = uVar20 + 1;
  if (uVar20 == uVar24) {
    uVar27 = (uint)uVar28;
    goto joined_r0x0001400b4612;
  }
  goto LAB_1400b4563;
}

