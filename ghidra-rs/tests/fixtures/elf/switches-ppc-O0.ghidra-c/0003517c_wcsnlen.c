
usize wcsnlen(usize max,i32 *str)

{
  usize uVar1;
  undefined4 in_register_00000020;
  int *piVar2;
  longlong lVar3;
  
  if (str == (i32 *)0x0) {
    return 0;
  }
                    /* Unresolved local var: usize i@[???] */
  piVar2 = (int *)(max - 4);
  uVar1 = 0;
  lVar3 = CONCAT44(in_register_00000020,str);
  do {
    piVar2 = piVar2 + 1;
    if (*piVar2 == 0) {
      return uVar1;
    }
    uVar1 = uVar1 + 1;
    lVar3 = lVar3 + -1;
  } while (lVar3 != 0);
  return (usize)str;
}

