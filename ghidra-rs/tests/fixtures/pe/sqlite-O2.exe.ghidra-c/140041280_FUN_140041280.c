
ulonglong FUN_140041280(byte *param_1,longlong *param_2,int *param_3)

{
  byte *pbVar1;
  byte bVar2;
  byte bVar3;
  ushort uVar4;
  longlong lVar5;
  longlong *plVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  ulonglong uVar11;
  char *pcVar12;
  byte *pbVar13;
  longlong lVar14;
  uint uVar15;
  undefined1 uVar16;
  undefined2 uVar17;
  int iVar18;
  undefined1 uVar19;
  undefined8 uVar20;
  int iVar21;
  code *pcVar22;
  
  lVar14 = *param_2;
  pcVar22 = FUN_1400473f0;
  if (*(ushort *)(lVar14 + 8) < 0xe) {
    uVar4 = *(ushort *)(param_2[1] + 8);
    if (**(byte **)(lVar14 + 0x18) == 0) {
      uVar16 = 1;
      uVar19 = 0xff;
    }
    else {
      if ((**(byte **)(lVar14 + 0x18) & 2) != 0) goto LAB_140041309;
      uVar16 = 0xff;
      uVar19 = 1;
    }
    *(undefined1 *)((longlong)param_2 + 0x14) = uVar19;
    *(undefined1 *)((longlong)param_2 + 0x15) = uVar16;
    if ((uVar4 & 4) == 0) {
      if (((uVar4 & 0x39) == 0) && (pcVar22 = FUN_1400473f0, *(longlong *)(lVar14 + 0x20) == 0)) {
        pcVar22 = FUN_140047510;
      }
    }
    else {
      pcVar22 = FUN_140047400;
    }
  }
LAB_140041309:
  *(undefined1 *)((longlong)param_2 + 0x13) = 0;
  uVar11 = FUN_140046290(param_1);
  if ((int)uVar11 == 0x10) {
    *param_3 = -1;
    uVar11 = 0;
  }
  else if ((int)uVar11 == 0) {
LAB_140041345:
    lVar14 = *(longlong *)(param_1 + 0x88);
    iVar21 = *(ushort *)(lVar14 + 0x18) - 1;
    iVar18 = iVar21 >> 1;
    *(short *)(param_1 + 0x56) = (short)iVar18;
    iVar10 = 0;
    do {
      lVar5 = *(longlong *)(lVar14 + 0x68);
      uVar11 = (ulonglong)
               (CONCAT11(*(undefined1 *)(*(longlong *)(lVar14 + 0x60) + (longlong)iVar18 * 2),
                         *(undefined1 *)(*(longlong *)(lVar14 + 0x60) + 1 + (longlong)iVar18 * 2)) &
               *(ushort *)(lVar14 + 0x1a));
      bVar2 = *(byte *)(lVar5 + uVar11);
      uVar15 = (uint)bVar2;
      pcVar12 = (char *)(lVar5 + uVar11 + 1);
      uVar17 = (undefined2)iVar18;
      if (*(byte *)(lVar14 + 0xb) < bVar2) {
        if ((-1 < *pcVar12) &&
           (uVar15 = (bVar2 & 0x7f) << 7 | (int)*pcVar12, uVar15 <= *(ushort *)(lVar14 + 0xe))) {
          pcVar12 = (char *)(lVar5 + uVar11 + 2);
          goto LAB_1400414e9;
        }
        (**(code **)(lVar14 + 0x80))
                  (lVar14,(lVar5 + uVar11) - (ulonglong)*(byte *)(lVar14 + 10),param_1 + 0x30);
        uVar11 = *(ulonglong *)(param_1 + 0x30);
        uVar15 = (uint)uVar11;
        if (((int)uVar15 < 2) ||
           (*(uint *)(*(longlong *)(param_1 + 0x20) + 0x40) <
            (uint)((uVar11 & 0xffffffff) /
                  (ulonglong)*(uint *)(*(longlong *)(param_1 + 0x20) + 0x38)))) {
          uVar20 = 0x11694;
          goto LAB_14004167e;
        }
        pbVar13 = (byte *)FUN_140002c10((ulonglong)(uVar15 + 0x12));
        if (pbVar13 == (byte *)0x0) {
          uVar11 = 7;
          goto LAB_1400416d8;
        }
        *(undefined2 *)(param_1 + 0x56) = uVar17;
        uVar7 = FUN_14002d250((longlong)param_1,0,uVar11 & 0xffffffff,(longlong *)pbVar13,0);
        pbVar1 = pbVar13 + (uVar15 & 0x7fffffff);
        pbVar1[0] = 0;
        pbVar1[1] = 0;
        pbVar1[2] = 0;
        pbVar1[3] = 0;
        pbVar1[4] = 0;
        pbVar1[5] = 0;
        pbVar1[6] = 0;
        pbVar1[7] = 0;
        pbVar1[8] = 0;
        pbVar1[9] = 0;
        pbVar1[10] = 0;
        pbVar1[0xb] = 0;
        pbVar1[0xc] = 0;
        pbVar1[0xd] = 0;
        pbVar1[0xe] = 0;
        pbVar1[0xf] = 0;
        (pbVar13 + (ulonglong)(uVar15 & 0x7fffffff) + 0x10)[0] = 0;
        (pbVar13 + (ulonglong)(uVar15 & 0x7fffffff) + 0x10)[1] = 0;
        param_1[1] = param_1[1] & 0xfb;
        if (uVar7 != 0) {
          if (DAT_14011ca28 != 0) {
            iVar10 = (*DAT_14011ca60)(pbVar13);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar10;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(pbVar13);
          uVar11 = (ulonglong)uVar7;
          goto LAB_1400416d8;
        }
        uVar11 = FUN_140042eb0(uVar15,pbVar13,param_2,0);
        iVar9 = (int)uVar11;
        if (DAT_14011ca28 != 0) {
          iVar8 = (*DAT_14011ca60)(pbVar13);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pbVar13);
      }
      else {
LAB_1400414e9:
        iVar9 = (*pcVar22)(uVar15,pcVar12,param_2);
      }
      if (iVar9 < 0) {
        iVar10 = iVar18 + 1;
        if (iVar21 < iVar10) goto LAB_140041512;
      }
      else {
        if (iVar9 == 0) {
          *param_3 = 0;
          *(undefined2 *)(param_1 + 0x56) = uVar17;
          if (*(char *)((longlong)param_2 + 0x13) == '\0') goto LAB_1400416d6;
          uVar20 = 0x116b4;
          goto LAB_14004167e;
        }
        iVar21 = iVar18 + -1;
        if (iVar21 < iVar10) goto LAB_140041512;
      }
      iVar18 = iVar10 + iVar21 >> 1;
    } while( true );
  }
  return uVar11;
LAB_140041512:
  if (*(char *)(lVar14 + 8) != '\0') {
    *(undefined2 *)(param_1 + 0x56) = uVar17;
    *param_3 = iVar9;
LAB_1400416d6:
    uVar11 = 0;
    goto LAB_1400416d8;
  }
  lVar5 = *(longlong *)(lVar14 + 0x50);
  if (iVar10 < (int)(uint)*(ushort *)(lVar14 + 0x18)) {
    uVar11 = (ulonglong)
             (CONCAT11(*(undefined1 *)(*(longlong *)(lVar14 + 0x60) + (longlong)iVar10 * 2),
                       *(undefined1 *)(*(longlong *)(lVar14 + 0x60) + 1 + (longlong)iVar10 * 2)) &
             *(ushort *)(lVar14 + 0x1a));
    uVar15 = (uint)*(byte *)(lVar5 + 2 + uVar11) << 8 |
             (uint)*(byte *)(lVar5 + 1 + uVar11) << 0x10 | (uint)*(byte *)(lVar5 + uVar11) << 0x18;
    pbVar13 = (byte *)(lVar5 + uVar11 + 3);
  }
  else {
    uVar11 = (ulonglong)*(byte *)(lVar14 + 9);
    uVar15 = (uint)*(byte *)(lVar5 + 10 + uVar11) << 8 |
             (uint)*(byte *)(lVar5 + 9 + uVar11) << 0x10 |
             (uint)*(byte *)(lVar5 + 8 + uVar11) << 0x18;
    pbVar13 = (byte *)(lVar5 + uVar11 + 0xb);
  }
  bVar2 = *pbVar13;
  *(short *)(param_1 + 0x56) = (short)iVar10;
  bVar3 = param_1[0x54];
  lVar14 = (longlong)(char)bVar3;
  if (0x12 < lVar14) {
    uVar20 = 0x11454;
LAB_14004167e:
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar20);
    uVar11 = 0xb;
    goto LAB_1400416d8;
  }
  plVar6 = *(longlong **)(param_1 + 0x20);
  param_1[0x46] = 0;
  param_1[0x47] = 0;
  param_1[1] = param_1[1] & 0xf9;
  *(short *)(param_1 + lVar14 * 2 + 0x58) = (short)iVar10;
  *(undefined8 *)(param_1 + lVar14 * 8 + 0x90) = *(undefined8 *)(param_1 + 0x88);
  param_1[0x56] = 0;
  param_1[0x57] = 0;
  param_1[0x54] = bVar3 + 1;
  uVar11 = FUN_1400464f0(plVar6,(ulonglong)(uVar15 | bVar2),(longlong *)(param_1 + 0x88),
                         (longlong)param_1,(uint)param_1[2]);
  if ((int)uVar11 != 0) {
LAB_1400416d8:
    param_1[0x46] = 0;
    param_1[0x47] = 0;
    return uVar11;
  }
  goto LAB_140041345;
}

