
ulonglong FUN_1400a64f0(longlong *param_1,ulonglong param_2,ulonglong param_3,ushort param_4,
                       uint *param_5,ushort param_6,undefined4 *param_7)

{
  double dVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  longlong lVar5;
  undefined1 (*pauVar6) [16];
  ulonglong *puVar7;
  longlong *plVar8;
  longlong lVar9;
  longlong *plVar10;
  undefined1 uVar11;
  short sVar12;
  int iVar13;
  undefined1 *puVar14;
  uint uVar15;
  longlong *plVar16;
  uint uVar17;
  char *pcVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  longlong lVar21;
  bool bVar22;
  
  lVar5 = param_1[1];
  pauVar6 = *(undefined1 (**) [16])(param_5 + 8);
  puVar7 = (ulonglong *)param_1[3];
  plVar8 = *(longlong **)*param_1;
  lVar21 = ((undefined8 *)*param_1)[1] + (ulonglong)(byte)puVar7[2] * 0x70;
  uVar3 = *param_5;
  *param_7 = 0;
  *puVar7 = param_2;
  if (0 < (longlong)(int)uVar3) {
    lVar9 = *(longlong *)(lVar5 + 0x20);
    puVar14 = (undefined1 *)(*(longlong *)(param_5 + 2) + 5);
    uVar17 = uVar3;
    do {
      *puVar14 = 0;
      if (((*(ulonglong *)(lVar9 + 0x28 + (longlong)*(int *)(puVar14 + 3) * 0x38) & ~param_3) == 0)
         && ((*(ushort *)((longlong)*(int *)(puVar14 + 3) * 0x38 + lVar9 + 0x14) & param_4) == 0)) {
        *puVar14 = 1;
      }
      puVar14 = puVar14 + 0xc;
      uVar17 = uVar17 - 1;
    } while (uVar17 != 0);
  }
  FUN_1400d1de0(pauVar6,0,(longlong)(int)uVar3 << 3);
  param_5[0xc] = 0;
  param_5[0xd] = 0;
  param_5[10] = 0;
  param_5[0xf] = 0;
  param_5[0x10] = 0xa2879f2e;
  param_5[0x11] = 0x546d42ae;
  param_5[0x12] = 0x19;
  param_5[0x13] = 0;
  param_5[0x14] = 0;
  *(undefined8 *)(param_5 + 0x16) = *(undefined8 *)(lVar21 + 0x60);
  plVar16 = (longlong *)(*(longlong *)(lVar21 + 0x28) + 0x50);
  do {
    plVar10 = (longlong *)*plVar16;
    plVar16 = plVar10 + 5;
  } while (*plVar10 != *plVar8);
  plVar16 = (longlong *)plVar10[2];
  uVar17 = (**(code **)(*plVar16 + 0x18))(plVar16);
  if ((uVar17 != 0) && (uVar17 != 0x13)) {
    if (uVar17 == 7) {
      lVar21 = *plVar8;
      if ((*(char *)(lVar21 + 99) == '\0') && (*(char *)(lVar21 + 100) == '\0')) {
        *(undefined1 *)(lVar21 + 99) = 1;
        if (0 < *(int *)(lVar21 + 0xe4)) {
          *(undefined4 *)(lVar21 + 0x198) = 1;
        }
        *(int *)(lVar21 + 0x1a0) = *(int *)(lVar21 + 0x1a0) + 1;
        *(undefined2 *)(lVar21 + 0x1a4) = 0;
        if (*(longlong *)(lVar21 + 0x160) != 0) {
          *(undefined4 *)(*(longlong *)(lVar21 + 0x160) + 0x18) = 7;
        }
      }
    }
    else {
      FUN_1400117e0(plVar8);
    }
  }
  lVar21 = plVar16[2];
  if (lVar21 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar13 = (*DAT_14011ca60)(lVar21);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar13;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar21);
  }
  plVar16[2] = 0;
  if (uVar17 == 0x13) {
    return 0;
  }
  if (uVar17 != 0) {
    return (ulonglong)uVar17;
  }
  if ((int)uVar3 < 1) {
    *(undefined2 *)((longlong)puVar7 + 0x1e) = 0;
    *(undefined2 *)((longlong)puVar7 + 0x2c) = 0;
  }
  else {
    uVar20 = 0;
    FUN_1400d1de0((undefined1 (*) [16])puVar7[7],0,(ulonglong)uVar3 * 8);
    *(undefined2 *)((longlong)puVar7 + 0x1e) = 0;
    pcVar18 = (char *)(*(longlong *)(param_5 + 2) + 5);
    uVar17 = 0xffffffff;
    do {
      iVar13 = *(int *)(*pauVar6 + uVar20 * 8);
      if (0 < iVar13) {
        if ((int)uVar3 < iVar13) goto LAB_1400a6905;
        uVar4 = *(uint *)(pcVar18 + 3);
        if (((int)uVar4 < 0) || (*(int *)(lVar5 + 0x14) <= (int)uVar4)) goto LAB_1400a6905;
        uVar15 = iVar13 - 1;
        if ((*(longlong *)(puVar7[7] + (ulonglong)uVar15 * 8) != 0) || (*pcVar18 == '\0'))
        goto LAB_1400a6905;
        lVar21 = *(longlong *)(lVar5 + 0x20);
        *puVar7 = *puVar7 | *(ulonglong *)(lVar21 + 0x28 + (ulonglong)uVar4 * 0x38);
        lVar21 = (ulonglong)uVar4 * 0x38 + lVar21;
        if ((int)uVar17 < (int)uVar15) {
          uVar17 = uVar15;
        }
        *(longlong *)(puVar7[7] + (ulonglong)uVar15 * 8) = lVar21;
        if ((uVar20 < 0x10 && (*pauVar6)[uVar20 * 8 + 4] != '\0') &&
           ((param_6 >> ((uint)uVar20 & 0x1f) & 1) == 0)) {
          *(ushort *)((longlong)puVar7 + 0x1e) =
               *(ushort *)((longlong)puVar7 + 0x1e) | (ushort)(1 << ((byte)uVar15 & 0x1f));
          bVar2 = *(byte *)(lVar21 + 0x14);
        }
        else {
          bVar2 = *(byte *)(lVar21 + 0x14);
        }
        if ((bVar2 & 1) != 0) {
          param_5[0xf] = 0;
          *(byte *)(param_5 + 0x14) = (byte)param_5[0x14] & 0xfe;
          *param_7 = 1;
        }
      }
      uVar20 = uVar20 + 1;
      pcVar18 = pcVar18 + 0xc;
    } while (uVar3 != uVar20);
    *(short *)((longlong)puVar7 + 0x2c) = (short)(uVar17 + 1);
    if (-1 < (int)uVar17) {
      uVar20 = 0;
      do {
        if (*(longlong *)(puVar7[7] + uVar20 * 8) == 0) {
LAB_1400a6905:
          FUN_1400117e0(plVar8);
          return 1;
        }
        uVar20 = uVar20 + 1;
      } while (uVar17 + 1 != uVar20);
    }
  }
  *(uint *)(puVar7 + 3) = param_5[10];
  *(char *)((longlong)puVar7 + 0x1c) = (char)param_5[0xe];
  param_5[0xe] = 0;
  puVar7[4] = *(ulonglong *)(param_5 + 0xc);
  if (param_5[0xf] == 0) {
    uVar11 = 0;
  }
  else {
    uVar11 = (undefined1)param_5[4];
  }
  *(undefined1 *)((longlong)puVar7 + 0x1d) = uVar11;
  *(undefined2 *)((longlong)puVar7 + 0x12) = 0;
  dVar1 = *(double *)(param_5 + 0x10);
  if (dVar1 <= 1.0) {
LAB_1400a6959:
    sVar12 = 0;
  }
  else if (dVar1 <= 2000000000.0) {
    uVar20 = (longlong)(dVar1 - 9.223372036854776e+18) & (longlong)dVar1 >> 0x3f | (longlong)dVar1;
    if (uVar20 < 8) {
      if (uVar20 < 2) goto LAB_1400a6959;
      sVar12 = 0x28;
      do {
        sVar12 = sVar12 + -10;
        bVar22 = uVar20 < 4;
        uVar20 = uVar20 * 2;
      } while (bVar22);
    }
    else {
      sVar12 = 0x28;
      if (0xff < uVar20) {
        sVar12 = 0x28;
        uVar19 = uVar20;
        do {
          sVar12 = sVar12 + 0x28;
          uVar20 = uVar19 >> 4;
          bVar22 = 0xfff < uVar19;
          uVar19 = uVar20;
        } while (bVar22);
      }
      if (0xf < uVar20) {
        uVar19 = uVar20;
        do {
          sVar12 = sVar12 + 10;
          uVar20 = uVar19 >> 1;
          bVar22 = 0x1f < uVar19;
          uVar19 = uVar20;
        } while (bVar22);
      }
    }
    sVar12 = sVar12 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar20 & 7) * 2) + -10;
  }
  else {
    sVar12 = (ushort)((ulonglong)dVar1 >> 0x34) * 10 + -0x27ec;
  }
  *(short *)((longlong)puVar7 + 0x14) = sVar12;
  uVar20 = *(ulonglong *)(param_5 + 0x12);
  if (uVar20 < 8) {
    if (uVar20 < 2) {
      sVar12 = 0;
      goto LAB_1400a6adc;
    }
    sVar12 = 0x28;
    do {
      sVar12 = sVar12 + -10;
      bVar22 = uVar20 < 4;
      uVar20 = uVar20 * 2;
    } while (bVar22);
  }
  else {
    sVar12 = 0x28;
    if (0xff < uVar20) {
      sVar12 = 0x28;
      uVar19 = uVar20;
      do {
        sVar12 = sVar12 + 0x28;
        uVar20 = uVar19 >> 4;
        bVar22 = 0xfff < uVar19;
        uVar19 = uVar20;
      } while (bVar22);
    }
    if (0xf < uVar20) {
      uVar19 = uVar20;
      do {
        sVar12 = sVar12 + 10;
        uVar20 = uVar19 >> 1;
        bVar22 = 0x1f < uVar19;
        uVar19 = uVar20;
      } while (bVar22);
    }
  }
  sVar12 = sVar12 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar20 & 7) * 2) + -10;
LAB_1400a6adc:
  *(short *)((longlong)puVar7 + 0x16) = sVar12;
  *(uint *)(puVar7 + 5) = (param_5[0x14] & 1) << 0xc | (uint)puVar7[5] & 0xffffefff;
  uVar20 = FUN_1400a6b60(param_1,puVar7);
  if (*(char *)((longlong)puVar7 + 0x1c) != '\0') {
    uVar19 = puVar7[4];
    if (uVar19 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar13 = (*DAT_14011ca60)(uVar19);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar13;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(uVar19);
    }
    *(undefined1 *)((longlong)puVar7 + 0x1c) = 0;
  }
  return uVar20 & 0xffffffff;
}

