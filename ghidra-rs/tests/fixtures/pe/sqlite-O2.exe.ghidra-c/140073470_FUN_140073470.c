
int * FUN_140073470(longlong *param_1,int *param_2,ulonglong *param_3)

{
  int *piVar1;
  byte bVar2;
  longlong lVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  int iVar13;
  int *piVar14;
  longlong lVar15;
  longlong lVar16;
  ulonglong uVar17;
  
  if (param_3 == (ulonglong *)0x0) {
    return param_2;
  }
  lVar3 = *param_1;
  uVar17 = *param_3;
  if (param_2 == (int *)0x0 || uVar17 == 0) {
    if (param_2 == (int *)0x0) {
      if (lVar3 == 0) {
        piVar14 = (int *)FUN_140002c10(0x40);
      }
      else {
        piVar14 = (int *)FUN_14001cfd0(lVar3,0x40);
      }
      if (piVar14 == (int *)0x0) {
        piVar14 = (int *)0x0;
      }
      else {
        piVar14[0xc] = 0;
        piVar14[0xd] = 0;
        piVar14[0xe] = 0;
        piVar14[0xf] = 0;
        piVar14[8] = 0;
        piVar14[9] = 0;
        piVar14[10] = 0;
        piVar14[0xb] = 0;
        piVar14[4] = 0;
        piVar14[5] = 0;
        piVar14[6] = 0;
        piVar14[7] = 0;
        piVar14[0] = 0;
        piVar14[1] = 0;
        piVar14[2] = 0;
        piVar14[3] = 0;
      }
      goto LAB_1400735a4;
    }
    iVar13 = *param_2;
  }
  else {
    iVar13 = *param_2;
    if (0 < iVar13) {
      lVar16 = 0;
LAB_1400734ec:
      lVar15 = 0;
      do {
        bVar2 = *(byte *)(uVar17 + lVar15);
        if (bVar2 == *(byte *)(*(longlong *)(param_2 + lVar16 * 0xc + 4) + lVar15)) {
          if ((ulonglong)bVar2 == 0) goto code_r0x000140073523;
        }
        else if ((&DAT_1400fd2b0)[bVar2] !=
                 (&DAT_1400fd2b0)[*(byte *)(*(longlong *)(param_2 + lVar16 * 0xc + 4) + lVar15)])
        goto LAB_1400734e0;
        lVar15 = lVar15 + 1;
      } while( true );
    }
  }
LAB_140073548:
  uVar17 = (longlong)iVar13 * 0x30 + 0x40;
  if (param_2 < *(int **)(lVar3 + 0x1f0)) {
    piVar14 = param_2;
    if (param_2 < *(int **)(lVar3 + 0x1e0)) {
      if ((*(int **)(lVar3 + 0x1e8) <= param_2) && (uVar17 <= *(ushort *)(lVar3 + 0x1a6)))
      goto LAB_1400735a4;
    }
    else if (uVar17 < 0x81) goto LAB_1400735a4;
  }
  piVar14 = (int *)FUN_14001d080(lVar3,(undefined8 *)param_2,uVar17);
LAB_1400735a4:
  if (*(char *)(lVar3 + 99) != '\0') {
    FUN_140050c20(lVar3,param_3);
    if (*(longlong *)(lVar3 + 0x300) != 0) {
      FUN_14001cf80(lVar3,(ulonglong)param_3);
      return param_2;
    }
    if (param_3 < *(ulonglong **)(lVar3 + 0x1f0)) {
      if (*(ulonglong **)(lVar3 + 0x1e0) <= param_3) {
        *param_3 = *(ulonglong *)(lVar3 + 0x1d8);
        *(ulonglong **)(lVar3 + 0x1d8) = param_3;
        return param_2;
      }
      if (*(ulonglong **)(lVar3 + 0x1e8) <= param_3) {
        *param_3 = *(ulonglong *)(lVar3 + 0x1c8);
        *(ulonglong **)(lVar3 + 0x1c8) = param_3;
        return param_2;
      }
    }
    if (DAT_14011ca28 != 0) {
      iVar13 = (*DAT_14011ca60)(param_3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar13;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(param_3);
    return param_2;
  }
  lVar16 = (longlong)*piVar14;
  *piVar14 = *piVar14 + 1;
  uVar17 = *param_3;
  iVar13 = *(int *)((longlong)param_3 + 4);
  uVar9 = param_3[1];
  iVar4 = *(int *)((longlong)param_3 + 0xc);
  uVar10 = param_3[2];
  iVar5 = *(int *)((longlong)param_3 + 0x14);
  uVar11 = param_3[3];
  iVar6 = *(int *)((longlong)param_3 + 0x1c);
  iVar7 = *(int *)((longlong)param_3 + 0x24);
  uVar12 = param_3[5];
  iVar8 = *(int *)((longlong)param_3 + 0x2c);
  piVar1 = piVar14 + lVar16 * 0xc + 0xc;
  *piVar1 = (int)param_3[4];
  piVar1[1] = iVar7;
  piVar1[2] = (int)uVar12;
  piVar1[3] = iVar8;
  piVar1 = piVar14 + lVar16 * 0xc + 8;
  *piVar1 = (int)uVar10;
  piVar1[1] = iVar5;
  piVar1[2] = (int)uVar11;
  piVar1[3] = iVar6;
  piVar1 = piVar14 + lVar16 * 0xc + 4;
  *piVar1 = (int)uVar17;
  piVar1[1] = iVar13;
  piVar1[2] = (int)uVar9;
  piVar1[3] = iVar4;
  if (*(longlong *)(lVar3 + 0x300) != 0) {
    FUN_14001cf80(lVar3,(ulonglong)param_3);
    return piVar14;
  }
  if (param_3 < *(ulonglong **)(lVar3 + 0x1f0)) {
    if (*(ulonglong **)(lVar3 + 0x1e0) <= param_3) {
      *param_3 = *(ulonglong *)(lVar3 + 0x1d8);
      *(ulonglong **)(lVar3 + 0x1d8) = param_3;
      return piVar14;
    }
    if (*(ulonglong **)(lVar3 + 0x1e8) <= param_3) {
      *param_3 = *(ulonglong *)(lVar3 + 0x1c8);
      *(ulonglong **)(lVar3 + 0x1c8) = param_3;
      return piVar14;
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar13 = (*DAT_14011ca60)(param_3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar13;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(param_3);
  return piVar14;
code_r0x000140073523:
  FUN_1400117e0(param_1);
  iVar13 = *param_2;
LAB_1400734e0:
  lVar16 = lVar16 + 1;
  if (iVar13 <= lVar16) goto LAB_140073548;
  goto LAB_1400734ec;
}

