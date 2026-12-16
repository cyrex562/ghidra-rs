
usize wcscspn(i32 *dst,i32 *values)

{
  usize uVar1;
  usize uVar2;
  int iVar3;
  longlong lVar4;
  int *piVar5;
  longlong lVar6;
  
  uVar1 = 0xffffffff;
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar5 = dst + -1;
  do {
    piVar5 = piVar5 + 1;
    uVar1 = uVar1 + 1;
  } while (*piVar5 != 0);
                    /* Unresolved local var: usize i@[???] */
  piVar5 = values + -1;
  iVar3 = -1;
  lVar6 = 0;
  do {
    lVar4 = lVar6;
    piVar5 = piVar5 + 1;
    iVar3 = iVar3 + 1;
    lVar6 = lVar4 + 1;
  } while (*piVar5 != 0);
  if ((uVar1 != 0) && (iVar3 != 0)) {
                    /* Unresolved local var: i32 c@[???]
                       Unresolved local var: usize i@[???] */
    uVar2 = 0;
    do {
      lVar6 = lVar4;
      piVar5 = values + -1;
      do {
        piVar5 = piVar5 + 1;
                    /* Unresolved local var: i32 value@[???] */
        if (dst[uVar2] == *piVar5) {
          return uVar2;
        }
        lVar6 = lVar6 + -1;
      } while (lVar6 != 0);
      uVar2 = uVar2 + 1;
    } while (uVar2 != uVar1);
  }
  return uVar1;
}

