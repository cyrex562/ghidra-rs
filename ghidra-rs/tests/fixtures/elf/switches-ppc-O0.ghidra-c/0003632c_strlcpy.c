
usize strlcpy(c_char *dst,c_char *src,usize dst_total_len)

{
  c_char *pcVar1;
  uint uVar2;
  c_char *pcVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar1 = src + -1;
  uVar2 = 0;
  do {
    uVar4 = uVar2;
    pcVar1 = pcVar1 + 1;
    uVar2 = uVar4 + 1;
  } while (*pcVar1 != 0);
  if (dst_total_len != 0) {
                    /* Unresolved local var: u32 copying_len@[???] */
    uVar2 = uVar4;
    if (dst_total_len - 1 <= uVar4) {
      uVar2 = dst_total_len - 1;
    }
    if (uVar2 != 0) {
      pcVar1 = src + -1;
      pcVar3 = dst + -1;
      uVar5 = uVar2;
      do {
        pcVar1 = pcVar1 + 1;
        pcVar3 = pcVar3 + 1;
        *pcVar3 = *pcVar1;
        uVar5 = uVar5 - 1;
      } while (uVar5 != 0);
    }
    dst[uVar2] = 0;
  }
  return uVar4;
}

