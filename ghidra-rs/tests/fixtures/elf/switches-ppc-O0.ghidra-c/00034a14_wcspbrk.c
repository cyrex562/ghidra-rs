
____0_i32 wcspbrk(i32 *haystack,i32 *needle)

{
  int iVar1;
  int iVar2;
  longlong lVar3;
  int *piVar4;
  longlong lVar5;
  
  iVar1 = -1;
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar4 = haystack + -1;
  do {
    piVar4 = piVar4 + 1;
    iVar1 = iVar1 + 1;
  } while (*piVar4 != 0);
                    /* Unresolved local var: usize i@[???] */
  piVar4 = needle + -1;
  iVar2 = -1;
  lVar5 = 0;
  do {
    lVar3 = lVar5;
    piVar4 = piVar4 + 1;
    iVar2 = iVar2 + 1;
    lVar5 = lVar3 + 1;
  } while (*piVar4 != 0);
  if ((iVar1 != 0) && (iVar2 != 0)) {
                    /* Unresolved local var: i32 c@[???]
                       Unresolved local var: usize i@[???] */
    iVar2 = 0;
    do {
      lVar5 = lVar3;
      piVar4 = needle + -1;
      do {
        piVar4 = piVar4 + 1;
                    /* Unresolved local var: i32 value@[???] */
        if (haystack[iVar2] == *piVar4) {
          return haystack + iVar2;
        }
        lVar5 = lVar5 + -1;
      } while (lVar5 != 0);
      iVar2 = iVar2 + 1;
    } while (iVar2 != iVar1);
  }
  return (____0_i32)0x0;
}

