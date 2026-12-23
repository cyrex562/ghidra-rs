
c_char * strncpy(c_char *dst,c_char *src,usize max)

{
  c_char *pcVar1;
  int iVar2;
  c_char *pcVar3;
  usize uVar4;
  uint uVar5;
  usize uVar6;
  
                    /* Unresolved local var: usize src_len@[???]
                       Unresolved local var: u32 copying_len@[???] */
  if (max != 0) {
    pcVar1 = src + -1;
    uVar5 = 0;
                    /* Unresolved local var: usize i@[???] */
    uVar4 = max;
    do {
      pcVar1 = pcVar1 + 1;
      if (*pcVar1 == 0) {
        uVar4 = max;
        if (uVar5 <= max) {
          uVar4 = uVar5;
        }
        if (uVar4 != 0) {
          pcVar1 = src + -1;
          pcVar3 = dst + -1;
          uVar6 = uVar4;
          do {
            pcVar1 = pcVar1 + 1;
            pcVar3 = pcVar3 + 1;
            *pcVar3 = *pcVar1;
            uVar6 = uVar6 - 1;
          } while (uVar6 != 0);
        }
        if (max <= uVar5) {
          return dst;
        }
        iVar2 = max - uVar4;
        pcVar1 = dst + (uVar4 - 1);
        do {
          pcVar1 = pcVar1 + 1;
          *pcVar1 = 0;
          iVar2 = iVar2 + -1;
        } while (iVar2 != 0);
        return dst;
      }
      uVar5 = uVar5 + 1;
      uVar4 = uVar4 - 1;
    } while (uVar4 != 0);
  }
  if (max != 0) {
    pcVar1 = src + -1;
    pcVar3 = dst + -1;
    do {
      pcVar1 = pcVar1 + 1;
      pcVar3 = pcVar3 + 1;
      *pcVar3 = *pcVar1;
      max = max - 1;
    } while (max != 0);
  }
  return dst;
}

