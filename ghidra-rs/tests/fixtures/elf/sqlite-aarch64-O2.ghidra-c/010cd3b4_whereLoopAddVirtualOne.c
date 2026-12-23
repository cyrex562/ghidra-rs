
uint whereLoopAddVirtualOne
               (long *param_1,ulong param_2,ulong param_3,ushort param_4,uint *param_5,uint param_6,
               undefined4 *param_7)

{
  long *plVar1;
  long lVar2;
  uint uVar3;
  u8 uVar4;
  ushort uVar5;
  uint uVar6;
  bool bVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  char *pcVar11;
  undefined1 uVar12;
  short sVar13;
  ulong uVar14;
  long lVar15;
  undefined8 uVar16;
  long *plVar17;
  undefined1 *puVar18;
  uint *puVar19;
  long lVar20;
  ulong uVar21;
  ulong *puVar22;
  long lVar23;
  ____u8 puVar24;
  long *plVar25;
  double dVar26;
  
  puVar22 = (ulong *)param_1[3];
  lVar2 = param_1[1];
  uVar10 = *param_5;
  puVar24 = *(____u8 *)(param_5 + 8);
  plVar1 = *(long **)*param_1;
  lVar23 = ((undefined8 *)*param_1)[1] + (ulong)(byte)puVar22[2] * 0x70;
  *param_7 = 0;
  *puVar22 = param_2;
  if (0 < (int)uVar10) {
    lVar15 = *(long *)(lVar2 + 0x20);
    puVar18 = (undefined1 *)(*(long *)(param_5 + 2) + 5);
    uVar8 = uVar10;
    do {
      *puVar18 = 0;
      lVar20 = lVar15 + (long)*(int *)(puVar18 + 3) * 0x38;
      if (((*(ulong *)(lVar20 + 0x28) & (param_3 ^ 0xffffffffffffffff)) == 0) &&
         ((*(ushort *)(lVar20 + 0x14) & param_4) == 0)) {
        *puVar18 = 1;
      }
      uVar8 = uVar8 - 1;
      puVar18 = puVar18 + 0xc;
    } while (uVar8 != 0);
  }
  fastMemset(puVar24,0,(long)(int)uVar10 << 3);
  uVar16 = *(undefined8 *)(lVar23 + 0x60);
  param_5[0xc] = 0;
  param_5[0xd] = 0;
  param_5[10] = 0;
  param_5[0xf] = 0;
  param_5[0x10] = 0xa2879f2e;
  param_5[0x11] = 0x546d42ae;
  param_5[0x12] = 0x19;
  param_5[0x13] = 0;
  lVar20 = *(long *)(lVar23 + 0x28);
  lVar15 = *plVar1;
  param_5[0x14] = 0;
  plVar25 = (long *)(lVar20 + 0x50);
  *(undefined8 *)(param_5 + 0x16) = uVar16;
  do {
    plVar17 = (long *)*plVar25;
    plVar25 = plVar17 + 5;
  } while (*plVar17 != lVar15);
  plVar25 = (long *)plVar17[2];
  uVar8 = (**(code **)(*plVar25 + 0x18))(plVar25,param_5);
  if (uVar8 != 0 && uVar8 != 0x13) {
    if (uVar8 == 7) {
      lVar15 = *plVar1;
      if ((*(char *)(lVar15 + 99) == '\0') && (*(char *)(lVar15 + 100) == '\0')) {
        *(undefined1 *)(lVar15 + 99) = 1;
        if (0 < *(int *)(lVar15 + 0xdc)) {
          *(undefined4 *)(lVar15 + 400) = 1;
        }
        *(undefined2 *)(lVar15 + 0x19c) = 0;
        *(int *)(lVar15 + 0x198) = *(int *)(lVar15 + 0x198) + 1;
        if (*(long *)(lVar15 + 0x158) != 0) {
          *(undefined4 *)(*(long *)(lVar15 + 0x158) + 0x18) = 7;
        }
      }
    }
    else {
      pcVar11 = (char *)plVar25[2];
      if (pcVar11 == (char *)0x0) {
        if (uVar8 == 0x204) {
          pcVar11 = "abort due to ROLLBACK";
        }
        else if (uVar8 == 0x65) {
          pcVar11 = "no more rows available";
        }
        else if (uVar8 == 100) {
          pcVar11 = "another row available";
        }
        else {
          uVar6 = uVar8 & 0xff;
          if ((uVar6 < 0x1d) && ((1L << ((ulong)uVar6 & 0x3f) & 0x1410004U) == 0)) {
            pcVar11 = (&sqlite3ErrStr_aMsg)[uVar6];
          }
          else {
            pcVar11 = "unknown error";
          }
        }
      }
      sqlite3ErrorMsg(plVar1,"%s",pcVar11);
    }
  }
  lVar15 = plVar25[2];
  if (lVar15 != 0) {
    if (sqlite3Config != 0) {
      iVar9 = (*DAT_01118580)(lVar15);
      sqlite3Stat = sqlite3Stat - iVar9;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar15);
  }
  plVar25[2] = 0;
  if (uVar8 == 0x13) {
    return 0;
  }
  if (uVar8 != 0) {
    return uVar8;
  }
  if ((int)uVar10 < 1) {
    *(undefined2 *)((long)puVar22 + 0x1e) = 0;
    *(undefined2 *)((long)puVar22 + 0x2c) = 0;
  }
  else {
    fastMemset((____u8)puVar22[7],0,(ulong)uVar10 << 3);
    *(undefined2 *)((long)puVar22 + 0x1e) = 0;
    uVar14 = 0;
    puVar24 = puVar24 + 4;
    puVar19 = (uint *)(*(long *)(param_5 + 2) + 8);
    uVar8 = 0xffffffff;
    do {
      iVar9 = *(int *)(puVar24 + -4);
      uVar6 = iVar9 - 1;
      if (0 < iVar9) {
        if (((((int)uVar10 < iVar9) || (uVar3 = *puVar19, (int)uVar3 < 0)) ||
            (*(int *)(lVar2 + 0x14) <= (int)uVar3)) ||
           ((*(long *)(puVar22[7] + (ulong)uVar6 * 8) != 0 ||
            (*(char *)((long)puVar19 + -3) == '\0')))) goto LAB_010cd7a4;
        lVar15 = *(long *)(lVar2 + 0x20) + (ulong)uVar3 * 0x38;
        uVar4 = *puVar24;
        uVar21 = *puVar22;
        uVar3 = uVar6;
        if ((int)uVar6 <= (int)uVar8) {
          uVar3 = uVar8;
        }
        *(long *)(puVar22[7] + (ulong)uVar6 * 8) = lVar15;
        *puVar22 = uVar21 | *(ulong *)(lVar15 + 0x28);
        if (((uVar4 == 0) || (0xf < uVar14)) ||
           (((param_6 & 0xffff) >> (ulong)((uint)uVar14 & 0x1f) & 1) != 0)) {
          uVar5 = *(ushort *)(lVar15 + 0x14);
        }
        else {
          *(ushort *)((long)puVar22 + 0x1e) =
               *(ushort *)((long)puVar22 + 0x1e) | (ushort)(1 << (ulong)(uVar6 & 0x1f));
          uVar5 = *(ushort *)(lVar15 + 0x14);
        }
        uVar8 = uVar3;
        if ((uVar5 & 1) != 0) {
          param_5[0xf] = 0;
          param_5[0x14] = param_5[0x14] & 0xfffffffe;
          *param_7 = 1;
        }
      }
      uVar14 = uVar14 + 1;
      puVar24 = puVar24 + 8;
      puVar19 = puVar19 + 3;
    } while (uVar10 != uVar14);
    uVar14 = (ulong)(uVar8 + 1);
    *(short *)((long)puVar22 + 0x2c) = (short)(uVar8 + 1);
    if (-1 < (int)uVar8) {
      plVar25 = (long *)puVar22[7];
      do {
        if (*plVar25 == 0) {
LAB_010cd7a4:
          sqlite3ErrorMsg(plVar1,"%s.xBestIndex malfunction",**(undefined8 **)(lVar23 + 0x28));
          return 1;
        }
        uVar14 = uVar14 - 1;
        plVar25 = plVar25 + 1;
      } while (uVar14 != 0);
    }
  }
  *(uint *)(puVar22 + 3) = param_5[10];
  *(char *)((long)puVar22 + 0x1c) = (char)param_5[0xe];
  param_5[0xe] = 0;
  puVar22[4] = *(ulong *)(param_5 + 0xc);
  uVar12 = 0;
  if (param_5[0xf] != 0) {
    uVar12 = (undefined1)param_5[4];
  }
  *(undefined1 *)((long)puVar22 + 0x1d) = uVar12;
  dVar26 = *(double *)(param_5 + 0x10);
  *(undefined2 *)((long)puVar22 + 0x12) = 0;
  if (dVar26 <= 1.0) {
LAB_010cd7d8:
    sVar13 = 0;
  }
  else if (dVar26 <= 2000000000.0) {
    uVar14 = (ulong)dVar26;
    if (uVar14 < 8) {
      if (uVar14 < 2) goto LAB_010cd7d8;
      sVar13 = 0x28;
      do {
        bVar7 = uVar14 < 4;
        uVar14 = uVar14 << 1;
        sVar13 = sVar13 + -10;
      } while (bVar7);
    }
    else {
      sVar13 = 0x28;
      uVar21 = uVar14;
      if (0xff < uVar14) {
        do {
          uVar14 = uVar21 >> 4;
          sVar13 = sVar13 + 0x28;
          bVar7 = 0xfff < uVar21;
          uVar21 = uVar14;
        } while (bVar7);
      }
      uVar21 = uVar14;
      if (0xf < uVar14) {
        do {
          uVar14 = uVar21 >> 1;
          sVar13 = sVar13 + 10;
          bVar7 = 0x1f < uVar21;
          uVar21 = uVar14;
        } while (bVar7);
      }
    }
    sVar13 = sVar13 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar14 & 7) * 2 + 0x20) + -10
    ;
  }
  else {
    sVar13 = (ushort)((ulong)dVar26 >> 0x34) * 10 + -0x27ec;
  }
  uVar14 = *(ulong *)(param_5 + 0x12);
  *(short *)((long)puVar22 + 0x14) = sVar13;
  if (uVar14 < 8) {
    if (uVar14 < 2) {
      sVar13 = 0;
      goto LAB_010cd910;
    }
    sVar13 = 0x28;
    do {
      bVar7 = uVar14 < 4;
      uVar14 = uVar14 << 1;
      sVar13 = sVar13 + -10;
    } while (bVar7);
  }
  else {
    sVar13 = 0x28;
    uVar21 = uVar14;
    if (0xff < uVar14) {
      do {
        uVar14 = uVar21 >> 4;
        sVar13 = sVar13 + 0x28;
        bVar7 = 0xfff < uVar21;
        uVar21 = uVar14;
      } while (bVar7);
    }
    uVar21 = uVar14;
    if (0xf < uVar14) {
      do {
        uVar14 = uVar21 >> 1;
        sVar13 = sVar13 + 10;
        bVar7 = 0x1f < uVar21;
        uVar21 = uVar14;
      } while (bVar7);
    }
  }
  sVar13 = sVar13 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar14 & 7) * 2 + 0x20) + -10;
LAB_010cd910:
  uVar10 = param_5[0x14];
  *(short *)((long)puVar22 + 0x16) = sVar13;
  *(uint *)(puVar22 + 5) =
       (uint)puVar22[5] & 0xffffe000 | (uint)puVar22[5] & 0xfff | (uVar10 & 1) << 0xc;
  uVar10 = whereLoopInsert(param_1,puVar22);
  if (*(char *)((long)puVar22 + 0x1c) != '\0') {
    uVar14 = puVar22[4];
    if (uVar14 != 0) {
      if (sqlite3Config != 0) {
        iVar9 = (*DAT_01118580)(uVar14);
        sqlite3Stat = sqlite3Stat - iVar9;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(uVar14);
    }
    *(undefined1 *)((long)puVar22 + 0x1c) = 0;
  }
  return uVar10;
}

