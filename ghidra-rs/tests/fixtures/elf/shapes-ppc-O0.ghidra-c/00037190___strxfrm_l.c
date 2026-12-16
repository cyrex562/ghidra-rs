
usize __strxfrm_l(____c_char dst,c_char *src,usize max)

{
  c_char *pcVar1;
  ____c_char pcVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
                    /* Unresolved local var: usize src_len@[???]
                       Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar1 = src + -1;
  uVar3 = 0;
  do {
    uVar4 = uVar3;
    pcVar1 = pcVar1 + 1;
    uVar3 = uVar4 + 1;
  } while (*pcVar1 != 0);
  if ((uVar4 & 0xffffffff) < (ulonglong)max) {
    uVar3 = uVar4 + 1;
    if ((uVar3 & 0xffffffff) < 2) {
      uVar3 = 1;
    }
    pcVar1 = src + -1;
    pcVar2 = dst + -1;
    do {
      pcVar1 = pcVar1 + 1;
      pcVar2 = pcVar2 + 1;
      *pcVar2 = *pcVar1;
      uVar3 = uVar3 - 1;
    } while (uVar3 != 0);
  }
  return (usize)uVar4;
}

