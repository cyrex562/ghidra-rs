
usize strxfrm(c_char *src,____c_char dst,usize max)

{
  c_char *pcVar1;
  c_char *pcVar2;
  ____c_char pcVar4;
  ulonglong uVar3;
  ulonglong uVar5;
  
                    /* Unresolved local var: usize src_len@[???] */
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar4 = dst + -1;
  uVar3 = 0;
  do {
    uVar5 = uVar3;
    pcVar4 = pcVar4 + 1;
    uVar3 = uVar5 + 1;
  } while (*pcVar4 != 0);
  if ((uVar5 & 0xffffffff) < (ulonglong)max) {
    uVar3 = uVar5 + 1;
    if ((uVar3 & 0xffffffff) < 2) {
      uVar3 = 1;
    }
    pcVar1 = dst + -1;
    pcVar2 = src + -1;
    do {
      pcVar1 = pcVar1 + 1;
      pcVar2 = pcVar2 + 1;
      *pcVar2 = *pcVar1;
      uVar3 = uVar3 - 1;
    } while (uVar3 != 0);
  }
  return (usize)uVar5;
}

