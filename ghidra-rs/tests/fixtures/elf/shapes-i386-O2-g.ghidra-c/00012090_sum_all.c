
/* WARNING: Unknown calling convention */

int sum_all(int n,...)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int *piVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iStack00000008;
  int local_14;
  
                    /* Unresolved local var: va_list ap@[???]
                       Unresolved local var: int total@[???] */
  piVar7 = &iStack00000008;
                    /* Unresolved local var: int i@[???] */
  if (n < 1) {
    iVar1 = 0;
  }
  else {
    uVar5 = 0;
    if (((uint)n < 8) ||
       (&local_14 < piVar7 + n && piVar7 < (int *)((int)register0x00000010 - 0x10U))) {
      iVar1 = 0;
      piVar3 = piVar7;
    }
    else {
      uVar5 = n & 0x7ffffff8;
      piVar3 = piVar7 + uVar5;
      iVar1 = 0;
      iVar2 = 0;
      iVar8 = 0;
      iVar9 = 0;
      iVar10 = 0;
      iVar11 = 0;
      iVar12 = 0;
      iVar13 = 0;
      uVar4 = uVar5;
      do {
        iVar10 = iVar10 + *piVar7;
        iVar11 = iVar11 + piVar7[1];
        iVar12 = iVar12 + piVar7[2];
        iVar13 = iVar13 + piVar7[3];
        iVar1 = iVar1 + piVar7[4];
        iVar2 = iVar2 + piVar7[5];
        iVar8 = iVar8 + piVar7[6];
        iVar9 = iVar9 + piVar7[7];
        piVar7 = piVar7 + 8;
        uVar4 = uVar4 - 8;
      } while (uVar4 != 0);
      iVar1 = iVar9 + iVar13 + iVar2 + iVar11 + iVar8 + iVar12 + iVar1 + iVar10;
      if (n == uVar5) {
        return iVar1;
      }
    }
    uVar6 = uVar5;
    for (uVar4 = n & 3; uVar4 != 0; uVar4 = uVar4 - 1) {
      iVar1 = iVar1 + *piVar3;
      uVar6 = uVar6 + 1;
      piVar3 = piVar3 + 1;
    }
    if (uVar5 - n < 0xfffffffd) {
      iVar2 = n - uVar6;
      piVar3 = piVar3 + 2;
      do {
        iVar1 = iVar1 + piVar3[-2] + piVar3[-1] + *piVar3 + piVar3[1];
        piVar3 = piVar3 + 4;
        iVar2 = iVar2 + -4;
      } while (iVar2 != 0);
    }
  }
  return iVar1;
}

