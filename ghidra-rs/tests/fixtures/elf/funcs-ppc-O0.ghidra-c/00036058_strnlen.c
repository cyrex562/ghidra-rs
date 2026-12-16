
usize strnlen(c_char *str,usize max)

{
  usize uVar1;
  undefined4 in_register_00000020;
  c_char *pcVar2;
  longlong lVar3;
  
  if (max == 0) {
    return 0;
  }
                    /* Unresolved local var: usize i@[???] */
  pcVar2 = str + -1;
  uVar1 = 0;
  lVar3 = CONCAT44(in_register_00000020,max);
  do {
    pcVar2 = pcVar2 + 1;
    if (*pcVar2 == 0) {
      return uVar1;
    }
    uVar1 = uVar1 + 1;
    lVar3 = lVar3 + -1;
  } while (lVar3 != 0);
  return max;
}

