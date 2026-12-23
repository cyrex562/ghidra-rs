
undefined8 analyzeAggregate(long param_1,char *param_2)

{
  uint uVar1;
  long *plVar2;
  int iVar3;
  char cVar4;
  undefined1 uVar5;
  short sVar6;
  int iVar7;
  long lVar8;
  ulong uVar9;
  undefined4 uVar10;
  long *plVar11;
  uint uVar12;
  undefined8 *puVar13;
  int *piVar14;
  short *psVar15;
  undefined8 uVar16;
  uint *puVar17;
  uint *puVar18;
  char *pcVar19;
  ulong uVar20;
  long lVar21;
  uint uVar22;
  ulong uVar23;
  
  plVar11 = *(long **)(param_1 + 0x28);
  cVar4 = *param_2;
  plVar2 = (long *)*plVar11;
  piVar14 = (int *)plVar11[1];
  lVar21 = plVar11[2];
  if (cVar4 == -0x58) {
LAB_010d5f84:
    if (piVar14 != (int *)0x0) {
      iVar7 = *piVar14;
      if (0 < iVar7) {
        piVar14 = piVar14 + 0x12;
        do {
          if (*(int *)(param_2 + 0x2c) == *piVar14) {
            uVar22 = *(uint *)(lVar21 + 0x28);
            uVar20 = *(ulong *)(lVar21 + 0x20);
            if ((int)uVar22 < 1) goto LAB_010d6098;
            uVar12 = 0;
            psVar15 = (short *)(uVar20 + 0x18);
            goto LAB_010d6074;
          }
          iVar7 = iVar7 + -1;
          piVar14 = piVar14 + 0x1c;
        } while (iVar7 != 0);
      }
    }
    return 1;
  }
  if (cVar4 != -0x59) {
    if (cVar4 != -0x5a) {
      return 0;
    }
    goto LAB_010d5f84;
  }
  if ((*(byte *)((long)plVar11 + 0x2a) >> 1 & 1) != 0) {
    return 0;
  }
  if (*(uint *)(param_1 + 0x20) != (uint)(byte)param_2[2]) {
    return 0;
  }
  uVar22 = *(uint *)(lVar21 + 0x38);
  if ((int)uVar22 < 1) {
LAB_010d60b0:
    uVar12 = 0;
  }
  else {
    puVar13 = *(undefined8 **)(lVar21 + 0x30);
    pcVar19 = (char *)*puVar13;
    if (pcVar19 == param_2) goto LAB_010d60b0;
    uVar1 = 0;
    do {
      uVar12 = uVar1;
      puVar13 = puVar13 + 4;
      iVar7 = sqlite3ExprCompare(0,pcVar19,param_2,0xffffffff);
      if (iVar7 == 0) {
        uVar22 = *(uint *)(lVar21 + 0x38);
        goto LAB_010d60b4;
      }
      uVar22 = *(uint *)(lVar21 + 0x38);
      uVar1 = uVar12 + 1;
      if ((int)uVar22 <= (int)uVar1) {
        uVar12 = uVar1;
        goto LAB_010d60b4;
      }
      pcVar19 = (char *)*puVar13;
    } while (pcVar19 != param_2);
    uVar12 = uVar12 + 1;
  }
LAB_010d60b4:
  if ((int)uVar12 < (int)uVar22) goto LAB_010d6328;
  uVar23 = (ulong)(int)uVar22;
  lVar8 = *plVar2;
  uVar20 = *(ulong *)(lVar21 + 0x30);
  uVar5 = *(undefined1 *)(lVar8 + 0x60);
  if ((uVar23 & uVar23 - 1) != 0) goto LAB_010d60d8;
  uVar9 = 0x20;
  if (uVar22 != 0) {
    uVar9 = uVar23 << 6;
  }
  if (uVar20 == 0) {
    uVar9 = sqlite3DbMallocRawNN(lVar8,uVar9);
LAB_010d6298:
    if (uVar9 == 0) {
      *(ulong *)(lVar21 + 0x30) = uVar20;
      uVar12 = 0xffffffff;
      goto LAB_010d6328;
    }
  }
  else {
    if (*(ulong *)(lVar8 + 0x1e8) <= uVar20) {
LAB_010d6290:
      uVar9 = dbReallocFinish(lVar8,uVar20);
      goto LAB_010d6298;
    }
    if (uVar20 < *(ulong *)(lVar8 + 0x1d8)) {
      if ((uVar20 < *(ulong *)(lVar8 + 0x1e0)) || (*(ushort *)(lVar8 + 0x19e) < uVar9))
      goto LAB_010d6290;
    }
    else if (0x80 < uVar9) goto LAB_010d6290;
LAB_010d60d8:
    uVar9 = uVar20;
  }
  puVar13 = (undefined8 *)(uVar9 + uVar23 * 0x20);
  puVar13[1] = 0;
  *puVar13 = 0;
  puVar13[3] = 0;
  puVar13[2] = 0;
  *(ulong *)(lVar21 + 0x30) = uVar9;
  *(int *)(lVar21 + 0x38) = *(int *)(lVar21 + 0x38) + 1;
  if (-1 < (int)uVar22) {
    puVar13 = (undefined8 *)(uVar9 + (ulong)uVar22 * 0x20);
    lVar8 = *plVar2;
    iVar7 = (int)plVar2[7] + 1;
    *puVar13 = param_2;
    *(int *)(plVar2 + 7) = iVar7;
    *(int *)(puVar13 + 2) = iVar7;
    if (*(undefined4 **)(param_2 + 0x20) == (undefined4 *)0x0) {
      uVar10 = 0;
    }
    else {
      uVar10 = **(undefined4 **)(param_2 + 0x20);
    }
    uVar16 = sqlite3FindFunction(lVar8,*(undefined8 *)(param_2 + 8),uVar10,uVar5,0);
    puVar13[1] = uVar16;
    if (((byte)param_2[4] >> 1 & 1) == 0) {
      iVar7 = -1;
    }
    else {
      iVar7 = *(int *)((long)plVar2 + 0x34);
      *(int *)((long)plVar2 + 0x34) = iVar7 + 1;
    }
    *(int *)((long)puVar13 + 0x14) = iVar7;
  }
  uVar12 = uVar22;
LAB_010d6328:
  *(short *)(param_2 + 0x32) = (short)uVar12;
  *(long *)(param_2 + 0x38) = lVar21;
  return 1;
  while( true ) {
    uVar12 = uVar12 + 1;
    psVar15 = psVar15 + 0x10;
    if (uVar22 == uVar12) break;
LAB_010d6074:
    if ((*(int *)(psVar15 + -4) == *(int *)(param_2 + 0x2c)) &&
       (*psVar15 == *(short *)(param_2 + 0x30))) {
      uVar22 = uVar12;
      goto LAB_010d6258;
    }
  }
LAB_010d6098:
  uVar23 = (ulong)(int)uVar22;
  if ((uVar23 & uVar23 - 1) != 0) goto LAB_010d60a8;
  lVar8 = *plVar2;
  uVar9 = 0x20;
  if (uVar22 != 0) {
    uVar9 = uVar23 << 6;
  }
  if (uVar20 == 0) {
    uVar9 = sqlite3DbMallocRawNN(lVar8,uVar9);
LAB_010d61a0:
    if (uVar9 == 0) {
      *(ulong *)(lVar21 + 0x20) = uVar20;
      uVar22 = 0xffffffff;
      goto LAB_010d6258;
    }
  }
  else {
    if (*(ulong *)(lVar8 + 0x1e8) <= uVar20) {
LAB_010d6198:
      uVar9 = dbReallocFinish(lVar8,uVar20);
      goto LAB_010d61a0;
    }
    if (uVar20 < *(ulong *)(lVar8 + 0x1d8)) {
      if ((uVar20 < *(ulong *)(lVar8 + 0x1e0)) || (*(ushort *)(lVar8 + 0x19e) < uVar9))
      goto LAB_010d6198;
    }
    else if (0x80 < uVar9) goto LAB_010d6198;
LAB_010d60a8:
    uVar9 = uVar20;
  }
  puVar13 = (undefined8 *)(uVar9 + uVar23 * 0x20);
  puVar13[1] = 0;
  *puVar13 = 0;
  puVar13[3] = 0;
  puVar13[2] = 0;
  *(ulong *)(lVar21 + 0x20) = uVar9;
  *(int *)(lVar21 + 0x28) = *(int *)(lVar21 + 0x28) + 1;
  if (-1 < (int)uVar22) {
    puVar13 = (undefined8 *)(uVar9 + (ulong)uVar22 * 0x20);
    sVar6 = *(short *)(param_2 + 0x30);
    uVar16 = *(undefined8 *)(param_2 + 0x40);
    iVar3 = *(int *)(param_2 + 0x2c);
    puVar17 = *(uint **)(lVar21 + 0x18);
    iVar7 = (int)plVar2[7] + 1;
    *(short *)(puVar13 + 3) = sVar6;
    *(int *)(plVar2 + 7) = iVar7;
    *(int *)(puVar13 + 2) = iVar3;
    *(int *)((long)puVar13 + 0x14) = iVar7;
    *puVar13 = uVar16;
    puVar13[1] = param_2;
    if (puVar17 != (uint *)0x0) {
      puVar18 = puVar17 + 2;
      if (0 < (int)*puVar17) {
        uVar12 = 0;
        do {
          pcVar19 = *(char **)puVar18;
          if (((*pcVar19 == -0x5a) && (*(int *)(pcVar19 + 0x2c) == iVar3)) &&
             (*(short *)(pcVar19 + 0x30) == sVar6)) {
            *(short *)((long)puVar13 + 0x1a) = (short)uVar12;
            if ((uVar12 >> 0xf & 1) == 0) goto LAB_010d6258;
            break;
          }
          uVar12 = uVar12 + 1;
          puVar18 = puVar18 + 6;
        } while (*puVar17 != uVar12);
      }
    }
    iVar7 = *(int *)(lVar21 + 0xc);
    *(short *)((long)puVar13 + 0x1a) = (short)iVar7;
    *(int *)(lVar21 + 0xc) = iVar7 + 1;
  }
LAB_010d6258:
  *(long *)(param_2 + 0x38) = lVar21;
  *param_2 = -0x58;
  *(short *)(param_2 + 0x32) = (short)uVar22;
  return 1;
}

