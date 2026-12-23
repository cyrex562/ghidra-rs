
int sum_all(uint param_1)

{
  int *piVar1;
  int *piVar2;
  int *piVar3;
  int *piVar4;
  int *piVar5;
  ulonglong uVar6;
  int *piVar7;
  int *piVar8;
  longlong lVar9;
  int *piVar10;
  int *piVar11;
  longlong lVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  undefined8 uVar21;
  undefined1 local_48 [8];
  int aiStack_40 [2];
  int local_38;
  undefined1 auStack_34 [52];
  
                    /* 0x135c  35  sum_all */
  piVar10 = &local_38;
  if ((int)param_1 < 1) {
    iVar13 = 0;
  }
  else {
    if ((param_1 < 0xd) ||
       ((local_48 < auStack_34 + (ulonglong)(param_1 - 1) * 8 && (piVar10 < aiStack_40)))) {
      lVar12 = 0;
      iVar13 = 0;
      piVar11 = piVar10;
    }
    else {
      iVar13 = 0;
      iVar14 = 0;
      iVar15 = 0;
      iVar16 = 0;
      iVar17 = 0;
      iVar18 = 0;
      iVar19 = 0;
      iVar20 = 0;
      uVar6 = 8;
      if ((param_1 & 7) != 0) {
        uVar6 = (ulonglong)param_1 & 7;
      }
      lVar12 = param_1 - uVar6;
      piVar11 = piVar10 + lVar12 * 2;
      lVar9 = lVar12;
      do {
        piVar7 = piVar10 + 2;
        uVar21 = *(undefined8 *)piVar10;
        piVar1 = piVar10 + 8;
        piVar8 = piVar10 + 10;
        piVar2 = piVar10 + 4;
        piVar3 = piVar10 + 0xc;
        lVar9 = lVar9 + -8;
        piVar4 = piVar10 + 6;
        piVar5 = piVar10 + 0xe;
        piVar10 = piVar10 + 0x10;
        iVar13 = (int)uVar21 + iVar13;
        iVar14 = (int)*(undefined8 *)piVar7 + iVar14;
        iVar15 = *piVar2 + iVar15;
        iVar16 = *piVar4 + iVar16;
        iVar17 = (int)*(undefined8 *)piVar1 + iVar17;
        iVar18 = (int)*(undefined8 *)piVar8 + iVar18;
        iVar19 = *piVar3 + iVar19;
        iVar20 = *piVar5 + iVar20;
      } while (lVar9 != 0);
      iVar13 = iVar17 + iVar13 + iVar18 + iVar14 + iVar19 + iVar15 + iVar20 + iVar16;
    }
    iVar14 = param_1 - (int)lVar12;
    do {
      iVar14 = iVar14 + -1;
      iVar13 = *piVar11 + iVar13;
      piVar11 = piVar11 + 2;
    } while (iVar14 != 0);
  }
  return iVar13;
}

