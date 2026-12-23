
i32 * wcscpy(i32 *dst,i32 *src)

{
  undefined1 *puVar1;
  ulonglong uVar2;
  undefined1 *puVar3;
  int *piVar4;
  
  uVar2 = 0xffffffffffffffff;
                    /* Unresolved local var: usize src_len@[???]
                       Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar4 = src + -1;
  do {
    piVar4 = piVar4 + 1;
    uVar2 = uVar2 + 1;
  } while (*piVar4 != 0);
  uVar2 = (uVar2 & 0x3fffffff) * 4 + 4;
  if ((uVar2 & 0xffffffff) != 0) {
    puVar1 = (undefined1 *)((int)src + -1);
    puVar3 = (undefined1 *)((int)dst + -1);
    do {
      puVar1 = puVar1 + 1;
      puVar3 = puVar3 + 1;
      *puVar3 = *puVar1;
      uVar2 = uVar2 - 1;
    } while (uVar2 != 0);
  }
  return dst;
}

