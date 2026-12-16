
usize wcsspn(i32 *dst,i32 *values)

{
  usize uVar1;
  usize uVar2;
  usize uVar3;
  int iVar4;
  longlong lVar5;
  int *piVar6;
  longlong lVar7;
  
  uVar3 = 0xffffffff;
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar6 = dst + -1;
  do {
    piVar6 = piVar6 + 1;
    uVar3 = uVar3 + 1;
  } while (*piVar6 != 0);
                    /* Unresolved local var: usize i@[???] */
  piVar6 = values + -1;
  iVar4 = -1;
  lVar7 = 0;
  do {
    lVar5 = lVar7;
    piVar6 = piVar6 + 1;
    iVar4 = iVar4 + 1;
    lVar7 = lVar5 + 1;
  } while (*piVar6 != 0);
  uVar1 = 0;
  uVar2 = uVar1;
  if ((uVar3 != 0) && (iVar4 != 0)) {
                    /* Unresolved local var: i32 c@[???]
                       Unresolved local var: usize i@[???] */
    do {
      lVar7 = lVar5;
      piVar6 = values + -1;
                    /* Unresolved local var: i32 value@[???] */
      while (piVar6 = piVar6 + 1, dst[uVar1] != *piVar6) {
        lVar7 = lVar7 + -1;
        if (lVar7 == 0) {
          return uVar1;
        }
      }
      uVar1 = uVar1 + 1;
      uVar2 = uVar3;
    } while (uVar1 != uVar3);
  }
  return uVar2;
}

