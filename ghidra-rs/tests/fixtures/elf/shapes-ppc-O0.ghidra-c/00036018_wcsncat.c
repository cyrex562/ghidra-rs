
i32 * wcsncat(i32 *dst,usize max,i32 *src)

{
  undefined1 *puVar1;
  int iVar2;
  int *piVar3;
  undefined1 *puVar4;
  int iVar5;
  i32 *piVar6;
  int *piVar7;
  
                    /* Unresolved local var: usize src_len@[???]
                       Unresolved local var: u32 copying_len@[???] */
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar3 = dst + -1;
  iVar2 = 0;
  do {
    iVar5 = iVar2;
    piVar3 = piVar3 + 1;
    iVar2 = iVar5 + 1;
  } while (*piVar3 != 0);
                    /* Unresolved local var: usize i@[???] */
  piVar7 = (int *)(max - 4);
  piVar6 = (i32 *)0xffffffff;
  do {
    piVar7 = piVar7 + 1;
    piVar6 = (i32 *)((int)piVar6 + 1);
  } while (*piVar7 != 0);
  if (piVar6 <= src) {
    src = piVar6;
  }
  iVar2 = (int)src * 4;
  if (iVar2 != 0) {
    puVar1 = (undefined1 *)(max - 1);
    puVar4 = (undefined1 *)((int)dst + iVar5 * 4 + -1);
    do {
      puVar1 = puVar1 + 1;
      puVar4 = puVar4 + 1;
      *puVar4 = *puVar1;
      iVar2 = iVar2 + -1;
    } while (iVar2 != 0);
  }
  piVar3[(int)src] = 0;
  return dst;
}

