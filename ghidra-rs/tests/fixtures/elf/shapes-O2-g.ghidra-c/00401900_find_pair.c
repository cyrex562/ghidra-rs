
int find_pair(int *a,int n,int target)

{
  int iVar1;
  int iVar2;
  ulong uVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  
                    /* Unresolved local var: int i@[???] */
  if (n < 1) {
    return -1;
  }
  uVar5 = 1;
                    /* Unresolved local var: int j@[???] */
  lVar6 = 0;
  lVar4 = -4;
  if ((ulong)(uint)n != 1) {
    do {
      uVar3 = uVar5;
      do {
        iVar2 = *(int *)((long)a + uVar3 * 4 + lVar6 + lVar4 + 4);
        iVar1 = *(int *)((long)a + lVar6) + iVar2;
        if (1000 < iVar1) break;
        if ((*(int *)((long)a + lVar6) != iVar2) && (iVar1 == target)) {
          return ((int)uVar5 + -1) * 0x10 + (int)uVar3;
        }
        uVar3 = uVar3 + 1;
      } while ((int)uVar3 < n);
      uVar5 = uVar5 + 1;
      lVar6 = lVar6 + 4;
      lVar4 = lVar4 + -4;
    } while (uVar5 != (uint)n);
  }
  return -1;
}

