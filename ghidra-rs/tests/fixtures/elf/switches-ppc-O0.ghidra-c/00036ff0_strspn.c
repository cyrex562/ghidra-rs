
usize strspn(c_char *dst,c_char *values)

{
  usize uVar1;
  usize uVar2;
  usize uVar3;
  ulonglong uVar4;
  c_char *pcVar5;
  ulonglong uVar6;
  
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar5 = dst + -1;
  uVar2 = 0;
  do {
    uVar3 = uVar2;
    pcVar5 = pcVar5 + 1;
    uVar2 = uVar3 + 1;
  } while (*pcVar5 != 0);
                    /* Unresolved local var: usize i@[???] */
  pcVar5 = values + -1;
  uVar6 = 0;
  do {
    uVar4 = uVar6;
    pcVar5 = pcVar5 + 1;
    uVar6 = uVar4 + 1;
  } while (*pcVar5 != 0);
  uVar1 = 0;
  uVar2 = uVar1;
  if ((uVar3 != 0) && ((uVar4 & 0xffffffff) != 0)) {
                    /* Unresolved local var: usize i@[???] */
    do {
      uVar6 = uVar4;
      pcVar5 = values + -1;
                    /* Unresolved local var: u8 value@[???] */
      while (pcVar5 = pcVar5 + 1, dst[uVar1] != *pcVar5) {
        uVar6 = uVar6 - 1;
        if (uVar6 == 0) {
          return uVar1;
        }
      }
      uVar1 = uVar1 + 1;
      uVar2 = uVar3;
    } while (uVar1 != uVar3);
  }
  return uVar2;
}

