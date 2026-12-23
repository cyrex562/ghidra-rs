
i32 * wcscat(i32 *dst,i32 *src)

{
  undefined1 *puVar1;
  int *piVar2;
  undefined1 *puVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int *piVar7;
  
                    /* Unresolved local var: usize src_len@[???]
                       Unresolved local var: u32 copying_len@[???]
                       Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar2 = dst + -1;
  iVar5 = 0;
  do {
    iVar4 = iVar5;
    piVar2 = piVar2 + 1;
    iVar5 = iVar4 + 1;
  } while (*piVar2 != 0);
                    /* Unresolved local var: usize i@[???] */
  piVar7 = src + -1;
  iVar5 = -1;
  do {
    piVar7 = piVar7 + 1;
    iVar5 = iVar5 + 1;
  } while (*piVar7 != 0);
  iVar6 = iVar5 * 4;
  if (iVar6 != 0) {
    puVar1 = (undefined1 *)((int)src + -1);
    puVar3 = (undefined1 *)((int)dst + iVar4 * 4 + -1);
    do {
      puVar1 = puVar1 + 1;
      puVar3 = puVar3 + 1;
      *puVar3 = *puVar1;
      iVar6 = iVar6 + -1;
    } while (iVar6 != 0);
  }
  piVar2[iVar5] = 0;
  return dst;
}

