
int sum_all(uint param_1)

{
  int iVar1;
  longlong lVar2;
  ulonglong uVar3;
  int *piVar4;
  int *piVar5;
  longlong lVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int local_res10;
  undefined1 auStackX_14 [20];
  undefined1 local_10 [8];
  
                    /* 0x14e0  35  sum_all */
  piVar4 = &local_res10;
  if ((int)param_1 < 1) {
    iVar1 = 0;
  }
  else {
    lVar6 = 0;
    if ((param_1 < 0xd) ||
       (local_10 < auStackX_14 + (ulonglong)(param_1 - 1) * 8 && piVar4 < local_10 + 8)) {
      iVar1 = 0;
      piVar5 = piVar4;
    }
    else {
      uVar3 = 4;
      if ((param_1 & 3) != 0) {
        uVar3 = (ulonglong)(param_1 & 3);
      }
      lVar6 = param_1 - uVar3;
      piVar5 = piVar4 + lVar6 * 2;
      iVar1 = 0;
      iVar9 = 0;
      iVar8 = 0;
      iVar10 = 0;
      lVar2 = lVar6;
      do {
        iVar8 = iVar8 + *piVar4;
        iVar10 = iVar10 + piVar4[2];
        iVar1 = iVar1 + piVar4[4];
        iVar9 = iVar9 + piVar4[6];
        piVar4 = piVar4 + 8;
        lVar2 = lVar2 + -4;
      } while (lVar2 != 0);
      iVar1 = iVar9 + iVar10 + iVar1 + iVar8;
    }
    iVar9 = (int)lVar6;
    uVar7 = param_1 - iVar9 & 3;
    if (uVar7 == 0) {
      iVar8 = iVar9;
    }
    else {
      iVar8 = 0;
      piVar4 = piVar5;
      do {
        piVar5 = piVar4 + 2;
        iVar1 = iVar1 + *piVar4;
        iVar8 = iVar8 + -1;
        piVar4 = piVar5;
      } while (-uVar7 != iVar8);
      iVar8 = iVar9 - iVar8;
    }
    if (iVar9 - param_1 < 0xfffffffd) {
      iVar8 = param_1 - iVar8;
      piVar5 = piVar5 + 4;
      do {
        iVar1 = iVar1 + piVar5[-4] + piVar5[-2] + *piVar5 + piVar5[2];
        piVar5 = piVar5 + 8;
        iVar8 = iVar8 + -4;
      } while (iVar8 != 0);
    }
  }
  return iVar1;
}

