
c_char * strncat(c_char *dst,usize max,c_char *src)

{
  int iVar1;
  c_char *pcVar2;
  int iVar3;
  c_char *pcVar4;
  c_char *pcVar5;
  int iVar6;
  char *pcVar7;
  c_char *pcVar8;
  
                    /* Unresolved local var: usize src_len@[???] */
  iVar3 = -1;
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar5 = dst + -1;
  iVar1 = 0;
  do {
    iVar6 = iVar1;
    pcVar5 = pcVar5 + 1;
    iVar3 = iVar3 + 1;
    iVar1 = iVar6 + 1;
  } while (*pcVar5 != 0);
  if (src == (c_char *)0x0) {
    pcVar5 = (c_char *)0x0;
  }
  else {
    pcVar7 = (char *)(max - 1);
    pcVar4 = (c_char *)0x0;
                    /* Unresolved local var: usize i@[???] */
    pcVar2 = src;
    do {
      pcVar7 = pcVar7 + 1;
      pcVar5 = pcVar4;
      if (*pcVar7 == '\0') break;
      pcVar4 = pcVar4 + 1;
      pcVar2 = pcVar2 + -1;
      pcVar5 = src;
    } while (pcVar2 != (c_char *)0x0);
    if (pcVar5 != (c_char *)0x0) {
      pcVar2 = (c_char *)(max - 1);
      pcVar4 = dst + iVar6 + -1;
      pcVar8 = pcVar5;
      do {
        pcVar2 = pcVar2 + 1;
        pcVar4 = pcVar4 + 1;
        *pcVar4 = *pcVar2;
        pcVar8 = pcVar8 + -1;
      } while (pcVar8 != (c_char *)0x0);
    }
  }
  (dst + iVar3)[(int)pcVar5] = 0;
  return dst;
}

