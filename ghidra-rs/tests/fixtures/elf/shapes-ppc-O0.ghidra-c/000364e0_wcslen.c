
usize wcslen(i32 *str)

{
  usize uVar1;
  int *piVar2;
  
  uVar1 = 0xffffffff;
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar2 = str + -1;
  do {
    piVar2 = piVar2 + 1;
    uVar1 = uVar1 + 1;
  } while (*piVar2 != 0);
  return uVar1;
}

