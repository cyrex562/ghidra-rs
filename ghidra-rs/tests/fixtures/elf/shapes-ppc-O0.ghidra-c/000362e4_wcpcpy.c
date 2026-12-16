
i32 * wcpcpy(i32 *src,i32 *dst)

{
  undefined1 *puVar1;
  ulonglong uVar2;
  longlong lVar3;
  int *piVar4;
  undefined1 *puVar5;
  
                    /* Unresolved local var: usize src_len@[???] */
  uVar2 = 0xffffffffffffffff;
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar4 = dst + -1;
  do {
    piVar4 = piVar4 + 1;
    uVar2 = uVar2 + 1;
  } while (*piVar4 != 0);
  lVar3 = (uVar2 & 0x3fffffff) * 4;
  uVar2 = lVar3 + 4;
  if ((uVar2 & 0xffffffff) != 0) {
    puVar1 = (undefined1 *)((int)dst + -1);
    puVar5 = (undefined1 *)((int)src + -1);
    do {
      puVar1 = puVar1 + 1;
      puVar5 = puVar5 + 1;
      *puVar5 = *puVar1;
      uVar2 = uVar2 - 1;
    } while (uVar2 != 0);
  }
  return (i32 *)((int)src + (int)lVar3);
}

