
int find_pair(int *a,int n,int target)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  int iVar5;
  int iVar6;
  ulong uVar7;
  int iVar8;
  int iVar9;
  int *piVar10;
  
                    /* Unresolved local var: int found@[???]
                       Unresolved local var: int i@[???] */
  iVar6 = 1;
  uVar7 = 0;
  iVar3 = -1;
  piVar4 = a;
  iVar5 = n;
  do {
    iVar5 = iVar5 + -1;
    piVar4 = piVar4 + 1;
    if (uVar7 == (n & (n >> 0x1f ^ 0xffffffffU))) {
      return iVar3;
    }
                    /* Unresolved local var: int j@[???] */
    iVar2 = iVar3;
    if ((int)(uVar7 + 1) < n) {
      piVar10 = piVar4;
      iVar9 = iVar6;
      iVar8 = iVar5;
      do {
        iVar1 = *piVar10 + a[uVar7];
        iVar2 = iVar3;
        if ((1000 < iVar1) || ((a[uVar7] != *piVar10 && (iVar2 = iVar9, iVar1 == target)))) break;
        iVar8 = iVar8 + -1;
        iVar9 = iVar9 + 1;
        piVar10 = piVar10 + 1;
        iVar2 = iVar3;
      } while (iVar8 != 0);
    }
    iVar6 = iVar6 + 0x11;
    uVar7 = uVar7 + 1;
    iVar3 = iVar2;
    if (-1 < iVar2) {
      return iVar2;
    }
  } while( true );
}

