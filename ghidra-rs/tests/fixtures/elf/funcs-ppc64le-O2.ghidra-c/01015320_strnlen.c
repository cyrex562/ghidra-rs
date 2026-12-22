
usize strnlen(c_char *str,usize max)

{
  usize uVar1;
  c_char *pcVar2;
  usize uVar3;
  
  if (max == 0) {
    return 0;
  }
                    /* Unresolved local var: usize i@[???] */
  pcVar2 = str + -1;
  uVar1 = 0;
  uVar3 = max;
  do {
    pcVar2 = pcVar2 + 1;
    if (*pcVar2 == 0) {
      return uVar1;
    }
    uVar1 = uVar1 + 1;
    uVar3 = uVar3 - 1;
  } while (uVar3 != 0);
  return max;
}

