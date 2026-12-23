
undefined8 FUN_1400afc60(longlong param_1,byte *param_2)

{
  byte bVar1;
  short sVar2;
  longlong *plVar3;
  longlong lVar4;
  undefined8 *puVar5;
  char *pcVar6;
  uint uVar7;
  char cVar8;
  undefined7 extraout_var;
  undefined8 *puVar9;
  undefined1 (*pauVar10) [16];
  int *piVar11;
  int iVar12;
  int *piVar13;
  byte *pbVar14;
  longlong *plVar15;
  uint uVar16;
  int iVar17;
  short *psVar18;
  ulonglong uVar19;
  int iVar20;
  uint uVar21;
  ulonglong uVar22;
  longlong lVar23;
  
  plVar15 = *(longlong **)(param_1 + 0x28);
  plVar3 = (longlong *)*plVar15;
  piVar13 = (int *)plVar15[1];
  lVar4 = plVar15[2];
  bVar1 = *param_2;
  if (bVar1 != 0xa8) {
    if (bVar1 == 0xa7) {
      if ((*(byte *)((longlong)plVar15 + 0x2a) & 2) != 0) {
        return 0;
      }
      if (*(uint *)(param_1 + 0x20) != (uint)param_2[2]) {
        return 0;
      }
      uVar21 = *(uint *)(lVar4 + 0x38);
      uVar16 = 0;
      if (0 < (int)uVar21) {
        plVar15 = *(longlong **)(lVar4 + 0x30);
        pbVar14 = (byte *)*plVar15;
        if (pbVar14 != param_2) {
          uVar7 = 0;
          do {
            uVar16 = uVar7;
            plVar15 = plVar15 + 4;
            cVar8 = FUN_14007c680((longlong *)0x0,pbVar14,param_2,0xffffffff);
            if ((int)CONCAT71(extraout_var,cVar8) == 0) {
              uVar21 = *(uint *)(lVar4 + 0x38);
              goto LAB_1400afe2d;
            }
            uVar21 = *(uint *)(lVar4 + 0x38);
            if ((int)uVar21 <= (int)(uVar16 + 1)) {
              uVar16 = uVar16 + 1;
              goto LAB_1400afe2d;
            }
            pbVar14 = (byte *)*plVar15;
            uVar7 = uVar16 + 1;
          } while (pbVar14 != param_2);
          uVar16 = uVar16 + 1;
        }
      }
LAB_1400afe2d:
      if ((int)uVar16 < (int)uVar21) goto LAB_1400b0057;
      lVar23 = *plVar3;
      bVar1 = *(byte *)(lVar23 + 0x60);
      puVar5 = *(undefined8 **)(lVar4 + 0x30);
      uVar22 = (ulonglong)(int)uVar21;
      if ((uVar22 & uVar22 - 1) != 0) goto LAB_1400afe4d;
      uVar19 = 0x20;
      if (uVar21 != 0) {
        uVar19 = uVar22 << 6;
      }
      if (puVar5 == (undefined8 *)0x0) {
        puVar9 = FUN_14001cfd0(lVar23,uVar19);
LAB_1400affc7:
        if (puVar9 == (undefined8 *)0x0) {
          *(undefined8 **)(lVar4 + 0x30) = puVar5;
          uVar16 = 0xffffffff;
          goto LAB_1400b0057;
        }
      }
      else {
        if (*(undefined8 **)(lVar23 + 0x1f0) <= puVar5) {
LAB_1400affbf:
          puVar9 = FUN_14001d080(lVar23,puVar5,uVar19);
          goto LAB_1400affc7;
        }
        if (puVar5 < *(undefined8 **)(lVar23 + 0x1e0)) {
          if ((puVar5 < *(undefined8 **)(lVar23 + 0x1e8)) || (*(ushort *)(lVar23 + 0x1a6) < uVar19))
          goto LAB_1400affbf;
        }
        else if (0x80 < uVar19) goto LAB_1400affbf;
LAB_1400afe4d:
        puVar9 = puVar5;
      }
      puVar9[uVar22 * 4 + 2] = 0;
      (puVar9 + uVar22 * 4 + 2)[1] = 0;
      puVar9[uVar22 * 4] = 0;
      (puVar9 + uVar22 * 4)[1] = 0;
      *(int *)(lVar4 + 0x38) = *(int *)(lVar4 + 0x38) + 1;
      *(undefined8 **)(lVar4 + 0x30) = puVar9;
      if (-1 < (int)uVar21) {
        uVar22 = (ulonglong)uVar21;
        puVar9[uVar22 * 4] = param_2;
        iVar17 = (int)plVar3[7] + 1;
        *(int *)(plVar3 + 7) = iVar17;
        *(int *)(puVar9 + uVar22 * 4 + 2) = iVar17;
        if (*(int **)(param_2 + 0x20) == (int *)0x0) {
          iVar17 = 0;
        }
        else {
          iVar17 = **(int **)(param_2 + 0x20);
        }
        pauVar10 = FUN_140018730(*plVar3,*(byte **)(param_2 + 8),iVar17,(uint)bVar1,'\0');
        puVar9[uVar22 * 4 + 1] = pauVar10;
        if ((param_2[4] & 2) == 0) {
          *(undefined4 *)((longlong)puVar9 + uVar22 * 0x20 + 0x14) = 0xffffffff;
        }
        else {
          iVar17 = *(int *)((longlong)plVar3 + 0x34);
          *(int *)((longlong)plVar3 + 0x34) = iVar17 + 1;
          *(int *)((longlong)puVar9 + uVar22 * 0x20 + 0x14) = iVar17;
        }
      }
      uVar16 = uVar21;
LAB_1400b0057:
      *(short *)(param_2 + 0x32) = (short)uVar16;
      *(longlong *)(param_2 + 0x38) = lVar4;
      return 1;
    }
    if (bVar1 != 0xa6) {
      return 0;
    }
  }
  if (piVar13 == (int *)0x0) {
    return 1;
  }
  iVar17 = *piVar13;
  if (iVar17 < 1) {
    return 1;
  }
  piVar13 = piVar13 + 0x13;
  while (*(int *)(param_2 + 0x2c) != *piVar13) {
    piVar13 = piVar13 + 0x1c;
    iVar17 = iVar17 + -1;
    if (iVar17 == 0) {
      return 1;
    }
  }
  puVar5 = *(undefined8 **)(lVar4 + 0x20);
  iVar17 = *(int *)(lVar4 + 0x28);
  uVar22 = (ulonglong)iVar17;
  if (0 < (longlong)uVar22) {
    psVar18 = (short *)(puVar5 + 3);
    iVar12 = 0;
    do {
      if ((*(int *)(psVar18 + -4) == *(int *)(param_2 + 0x2c)) &&
         (*psVar18 == *(short *)(param_2 + 0x30))) {
        iVar17 = iVar12;
        goto LAB_1400aff8d;
      }
      iVar12 = iVar12 + 1;
      psVar18 = psVar18 + 0x10;
    } while (iVar17 != iVar12);
  }
  if ((uVar22 & uVar22 - 1) != 0) goto LAB_1400afdbd;
  lVar23 = *plVar3;
  uVar19 = 0x20;
  if (iVar17 != 0) {
    uVar19 = uVar22 << 6;
  }
  if (puVar5 == (undefined8 *)0x0) {
    puVar9 = FUN_14001cfd0(lVar23,uVar19);
LAB_1400afebf:
    if (puVar9 == (undefined8 *)0x0) {
      *(undefined8 **)(lVar4 + 0x20) = puVar5;
      iVar17 = -1;
      goto LAB_1400aff8d;
    }
  }
  else {
    if (*(undefined8 **)(lVar23 + 0x1f0) <= puVar5) {
LAB_1400afeb7:
      puVar9 = FUN_14001d080(lVar23,puVar5,uVar19);
      goto LAB_1400afebf;
    }
    if (puVar5 < *(undefined8 **)(lVar23 + 0x1e0)) {
      if ((puVar5 < *(undefined8 **)(lVar23 + 0x1e8)) || (*(ushort *)(lVar23 + 0x1a6) < uVar19))
      goto LAB_1400afeb7;
    }
    else if (0x80 < uVar19) goto LAB_1400afeb7;
LAB_1400afdbd:
    puVar9 = puVar5;
  }
  lVar23 = uVar22 * 0x20;
  puVar9[uVar22 * 4 + 2] = 0;
  (puVar9 + uVar22 * 4 + 2)[1] = 0;
  puVar9[uVar22 * 4] = 0;
  (puVar9 + uVar22 * 4)[1] = 0;
  *(int *)(lVar4 + 0x28) = *(int *)(lVar4 + 0x28) + 1;
  *(undefined8 **)(lVar4 + 0x20) = puVar9;
  if (-1 < iVar17) {
    puVar9[uVar22 * 4] = *(undefined8 *)(param_2 + 0x40);
    iVar12 = *(int *)(param_2 + 0x2c);
    *(int *)(puVar9 + uVar22 * 4 + 2) = iVar12;
    sVar2 = *(short *)(param_2 + 0x30);
    *(short *)(puVar9 + uVar22 * 4 + 3) = sVar2;
    iVar20 = (int)plVar3[7] + 1;
    *(int *)(plVar3 + 7) = iVar20;
    *(int *)((longlong)puVar9 + lVar23 + 0x14) = iVar20;
    puVar9[uVar22 * 4 + 1] = param_2;
    piVar13 = *(int **)(lVar4 + 0x18);
    if ((piVar13 != (int *)0x0) && (0 < *piVar13)) {
      piVar11 = piVar13 + 2;
      iVar20 = 0;
      do {
        pcVar6 = *(char **)piVar11;
        if (((*pcVar6 == -0x5a) && (*(int *)(pcVar6 + 0x2c) == iVar12)) &&
           (*(short *)(pcVar6 + 0x30) == sVar2)) {
          *(short *)((longlong)puVar9 + lVar23 + 0x1a) = (short)iVar20;
          if (-1 < (short)iVar20) goto LAB_1400aff8d;
          break;
        }
        iVar20 = iVar20 + 1;
        piVar11 = piVar11 + 8;
      } while (*piVar13 != iVar20);
    }
    iVar12 = *(int *)(lVar4 + 0xc);
    *(int *)(lVar4 + 0xc) = iVar12 + 1;
    *(short *)((longlong)puVar9 + lVar23 + 0x1a) = (short)iVar12;
  }
LAB_1400aff8d:
  *(longlong *)(param_2 + 0x38) = lVar4;
  *param_2 = 0xa8;
  *(short *)(param_2 + 0x32) = (short)iVar17;
  return 1;
}

