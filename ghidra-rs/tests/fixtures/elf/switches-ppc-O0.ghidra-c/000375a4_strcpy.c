
c_char * strcpy(c_char *dst,c_char *src)

{
  longlong lVar1;
  c_char *pcVar2;
  c_char *pcVar3;
  longlong lVar4;
  ulonglong uVar5;
  
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar2 = src + -1;
  lVar1 = 0;
  do {
    lVar4 = lVar1;
    pcVar2 = pcVar2 + 1;
    lVar1 = lVar4 + 1;
  } while (*pcVar2 != 0);
  uVar5 = lVar4 + 1;
  if ((uVar5 & 0xffffffff) < 2) {
    uVar5 = 1;
  }
  pcVar2 = src + -1;
  pcVar3 = dst + -1;
  do {
    pcVar2 = pcVar2 + 1;
    pcVar3 = pcVar3 + 1;
    *pcVar3 = *pcVar2;
    uVar5 = uVar5 - 1;
  } while (uVar5 != 0);
  return dst;
}

