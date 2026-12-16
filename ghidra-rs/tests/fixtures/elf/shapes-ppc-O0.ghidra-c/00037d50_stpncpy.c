
c_char * stpncpy(usize max,c_char *dst,c_char *src)

{
  c_char *pcVar1;
  int iVar2;
  c_char *pcVar3;
  c_char *pcVar4;
  c_char *pcVar5;
  c_char *pcVar6;
  
                    /* Unresolved local var: usize src_len@[???]
                       Unresolved local var: u32 copying_len@[???] */
  if (src != (c_char *)0x0) {
    pcVar3 = dst + -1;
    pcVar4 = (c_char *)0x0;
                    /* Unresolved local var: usize i@[???] */
    pcVar1 = src;
    do {
      pcVar3 = pcVar3 + 1;
      if (*pcVar3 == 0) {
        pcVar3 = src;
        if (pcVar4 <= src) {
          pcVar3 = pcVar4;
        }
        if (pcVar3 != (c_char *)0x0) {
          pcVar1 = dst + -1;
          pcVar5 = (c_char *)(max - 1);
          pcVar6 = pcVar3;
          do {
            pcVar1 = pcVar1 + 1;
            pcVar5 = pcVar5 + 1;
            *pcVar5 = *pcVar1;
            pcVar6 = pcVar6 + -1;
          } while (pcVar6 != (c_char *)0x0);
        }
        if (pcVar4 < src) {
          iVar2 = (int)src - (int)pcVar3;
          pcVar1 = pcVar3 + (max - 1);
          do {
            pcVar1 = pcVar1 + 1;
            *pcVar1 = 0;
            iVar2 = iVar2 + -1;
          } while (iVar2 != 0);
        }
        return pcVar3 + max;
      }
      pcVar4 = pcVar4 + 1;
      pcVar1 = pcVar1 + -1;
    } while (pcVar1 != (c_char *)0x0);
  }
  if (src != (c_char *)0x0) {
    pcVar3 = dst + -1;
    pcVar1 = (c_char *)(max - 1);
    pcVar4 = src;
    do {
      pcVar3 = pcVar3 + 1;
      pcVar1 = pcVar1 + 1;
      *pcVar1 = *pcVar3;
      pcVar4 = pcVar4 + -1;
    } while (pcVar4 != (c_char *)0x0);
  }
  return src + max;
}

