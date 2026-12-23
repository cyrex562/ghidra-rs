
c_char * strcat(c_char *dst,c_char *src)

{
  int iVar1;
  c_char *pcVar2;
  int iVar3;
  c_char *pcVar4;
  longlong lVar5;
  int iVar6;
  
  iVar1 = -1;
                    /* Unresolved local var: usize src_len@[???]
                       Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar2 = dst + -1;
  iVar3 = 0;
  do {
    iVar6 = iVar3;
    pcVar2 = pcVar2 + 1;
    iVar1 = iVar1 + 1;
    iVar3 = iVar6 + 1;
  } while (*pcVar2 != 0);
                    /* Unresolved local var: usize i@[???] */
  pcVar2 = src + -1;
  lVar5 = -1;
  iVar3 = 0;
  do {
    pcVar2 = pcVar2 + 1;
    if (*pcVar2 == 0) goto LAB_000374bc;
    iVar3 = iVar3 + 1;
    lVar5 = lVar5 + -1;
  } while (lVar5 != 0);
  iVar3 = -1;
LAB_000374bc:
  if (iVar3 != 0) {
    pcVar2 = src + -1;
    pcVar4 = dst + iVar6 + -1;
    iVar6 = iVar3;
    do {
      pcVar2 = pcVar2 + 1;
      pcVar4 = pcVar4 + 1;
      *pcVar4 = *pcVar2;
      iVar6 = iVar6 + -1;
    } while (iVar6 != 0);
  }
  dst[iVar3 + iVar1] = 0;
  return dst;
}

