
void FUN_1400c4390(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  int *piVar1;
  int *piVar2;
  int iVar3;
  double *pdVar4;
  ulonglong *puVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  double dVar12;
  ulonglong uVar13;
  longlong lVar14;
  uint uVar15;
  longlong lVar16;
  longlong lVar17;
  uint uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  
  uVar13 = FUN_14000d060((ulonglong *)*param_3);
  pdVar4 = (double *)param_3[1];
  dVar12 = pdVar4[1];
  if (((ulonglong)dVar12 & 0x24) == 0) {
    if (((ulonglong)dVar12 & 8) == 0) {
      if ((((ulonglong)dVar12 & 0x12) == 0) || (pdVar4[2] == 0.0)) {
        uVar15 = 0;
        iVar3 = *(int *)(uVar13 + 0xc);
        goto joined_r0x0001400c4536;
      }
      lVar14 = FUN_140034180((longlong)pdVar4);
      uVar15 = (uint)lVar14;
    }
    else {
      lVar14 = FUN_140034140(*pdVar4);
      uVar15 = (uint)lVar14;
    }
    iVar3 = *(int *)(uVar13 + 0xc);
  }
  else {
    uVar15 = SUB84(*pdVar4,0);
    iVar3 = *(int *)(uVar13 + 0xc);
  }
joined_r0x0001400c4536:
  if (iVar3 == 0) {
    if (0 < *(int *)(uVar13 + 0x14)) {
      lVar14 = *(longlong *)(uVar13 + 0x20);
      lVar17 = 0;
      do {
        *(undefined4 *)(lVar14 + lVar17 * 4) = 1;
        lVar17 = lVar17 + 1;
      } while (lVar17 < *(int *)(uVar13 + 0x14));
    }
    goto LAB_1400c44d4;
  }
  if (0 < (int)uVar15) {
    lVar14 = *(longlong *)(uVar13 + 0x20);
    uVar18 = uVar15 & 0x7fffffff;
    if ((ulonglong)uVar18 < 8) {
      uVar19 = 0;
    }
    else {
      uVar19 = (ulonglong)(uVar15 & 0x7ffffff8);
      uVar20 = 0;
      do {
        piVar1 = (int *)(lVar14 + uVar20 * 4);
        iVar3 = piVar1[1];
        iVar6 = piVar1[2];
        iVar7 = piVar1[3];
        piVar2 = (int *)(lVar14 + 0x10 + uVar20 * 4);
        iVar8 = *piVar2;
        iVar9 = piVar2[1];
        iVar10 = piVar2[2];
        iVar11 = piVar2[3];
        piVar2 = (int *)(lVar14 + uVar20 * 4);
        *piVar2 = *piVar1 + 1;
        piVar2[1] = iVar3 + 1;
        piVar2[2] = iVar6 + 1;
        piVar2[3] = iVar7 + 1;
        piVar1 = (int *)(lVar14 + 0x10 + uVar20 * 4);
        *piVar1 = iVar8 + 1;
        piVar1[1] = iVar9 + 1;
        piVar1[2] = iVar10 + 1;
        piVar1[3] = iVar11 + 1;
        uVar20 = uVar20 + 8;
      } while (uVar19 != uVar20);
      if (uVar18 == (uVar15 & 0x7ffffff8)) goto LAB_1400c445e;
    }
    do {
      piVar1 = (int *)(lVar14 + uVar19 * 4);
      *piVar1 = *piVar1 + 1;
      uVar19 = uVar19 + 1;
    } while (uVar18 != uVar19);
  }
LAB_1400c445e:
  if ((int)uVar15 < *(int *)(uVar13 + 0x14)) {
    lVar14 = *(longlong *)(uVar13 + 0x20);
    lVar17 = *(longlong *)(uVar13 + 0x28);
    lVar16 = (longlong)(int)uVar15;
    do {
      piVar1 = (int *)(lVar17 + lVar16 * 4);
      *piVar1 = *piVar1 + 1;
      *(undefined4 *)(lVar14 + lVar16 * 4) = 1;
      lVar16 = lVar16 + 1;
    } while (lVar16 < *(int *)(uVar13 + 0x14));
  }
LAB_1400c44d4:
  uVar15 = *(int *)(uVar13 + 0xc) + 1;
  *(uint *)(uVar13 + 0xc) = uVar15;
  if ((*(int *)(uVar13 + 0x10) != 0) &&
     ((*(byte *)(uVar13 + 0x1c) + 1) * *(int *)(uVar13 + 0x10) < uVar15)) {
    *(byte *)(uVar13 + 0x1c) = *(byte *)(uVar13 + 0x1c) + 1;
    uVar13 = (ulonglong)(**(int **)(uVar13 + 0x28) != 0);
    puVar5 = (ulonglong *)*param_1;
    if ((*(byte *)((longlong)puVar5 + 9) & 0x24) != 0) {
      FUN_140034420((longlong *)puVar5,uVar13);
      return;
    }
    *puVar5 = uVar13;
    *(undefined2 *)(puVar5 + 1) = 4;
  }
  return;
}

