
/* WARNING: Unknown calling convention */

int find_pair(int *a,int n,int target)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int *piVar5;
  int iVar6;
  int iVar7;
  int local_20;
  
                    /* Unresolved local var: int found@[???] */
                    /* Unresolved local var: int i@[???] */
  iVar4 = 0;
  if (0 < n) {
    iVar4 = n;
  }
  iVar2 = -1;
  local_20 = n;
  iVar7 = 0;
  piVar5 = a;
  iVar6 = 0;
  do {
    if (iVar6 == iVar4) {
      return iVar2;
    }
                    /* Unresolved local var: int j@[???] */
    if (iVar6 + 1 < n) {
      iVar3 = 1;
      do {
        iVar1 = piVar5[iVar3] + a[iVar6];
        if (1000 < iVar1) break;
        if (iVar1 == target && a[iVar6] != piVar5[iVar3]) {
          iVar2 = iVar3 - iVar7;
          break;
        }
        iVar3 = iVar3 + 1;
      } while (local_20 != iVar3);
    }
    iVar7 = iVar7 + -0x11;
    local_20 = local_20 + -1;
    piVar5 = piVar5 + 1;
    iVar6 = iVar6 + 1;
    if (-1 < iVar2) {
      return iVar2;
    }
  } while( true );
}

