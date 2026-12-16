
usize strcspn(c_char *dst,c_char *values)

{
  usize uVar1;
  usize uVar2;
  ulonglong uVar3;
  c_char *pcVar4;
  ulonglong uVar5;
  
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar4 = dst + -1;
  uVar1 = 0;
  do {
    uVar2 = uVar1;
    pcVar4 = pcVar4 + 1;
    uVar1 = uVar2 + 1;
  } while (*pcVar4 != 0);
                    /* Unresolved local var: usize i@[???] */
  pcVar4 = values + -1;
  uVar5 = 0;
  do {
    uVar3 = uVar5;
    pcVar4 = pcVar4 + 1;
    uVar5 = uVar3 + 1;
  } while (*pcVar4 != 0);
  if ((uVar2 != 0) && ((uVar3 & 0xffffffff) != 0)) {
                    /* Unresolved local var: usize i@[???] */
    uVar1 = 0;
    do {
      uVar5 = uVar3;
      pcVar4 = values + -1;
      do {
        pcVar4 = pcVar4 + 1;
                    /* Unresolved local var: u8 value@[???] */
        if (dst[uVar1] == *pcVar4) {
          return uVar1;
        }
        uVar5 = uVar5 - 1;
      } while (uVar5 != 0);
      uVar1 = uVar1 + 1;
    } while (uVar1 != uVar2);
  }
  return uVar2;
}

