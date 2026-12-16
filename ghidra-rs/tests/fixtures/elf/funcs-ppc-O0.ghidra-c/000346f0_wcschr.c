
____0_i32 wcschr(i32 *str,i32 value)

{
  longlong lVar1;
  int *piVar2;
  int *piVar3;
  int iVar4;
  longlong lVar5;
  
                    /* Unresolved local var: usize len@[???] */
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar3 = str + -1;
  iVar4 = -1;
  lVar1 = 0;
  piVar2 = piVar3;
  do {
    lVar5 = lVar1;
    piVar2 = piVar2 + 1;
    iVar4 = iVar4 + 1;
    lVar1 = lVar5 + 1;
  } while (*piVar2 != 0);
  if ((value != 0) && (piVar2 = (int *)0x0, iVar4 != 0)) {
    do {
      piVar3 = piVar3 + 1;
      if (*piVar3 == value) {
        return piVar3;
      }
      lVar5 = lVar5 + -1;
    } while (lVar5 != 0);
  }
  return piVar2;
}

