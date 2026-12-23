
usize strlcat(c_char *dst,c_char *src,usize dst_total_len)

{
  c_char *pcVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  c_char *pcVar5;
  usize uVar6;
  uint uVar7;
  
                    /* Unresolved local var: usize dst_len@[???]
                       Unresolved local var: u32 copying_len@[???] */
  uVar2 = 0;
  uVar3 = uVar2;
  if (dst_total_len != 0) {
                    /* Unresolved local var: usize i@[???] */
    pcVar1 = dst + -1;
    uVar6 = dst_total_len;
    do {
      pcVar1 = pcVar1 + 1;
      uVar3 = uVar2;
      if (*pcVar1 == 0) break;
      uVar2 = uVar2 + 1;
      uVar6 = uVar6 - 1;
      uVar3 = dst_total_len;
    } while (uVar6 != 0);
  }
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar1 = src + -1;
  uVar2 = 0;
  do {
    uVar4 = uVar2;
    pcVar1 = pcVar1 + 1;
    uVar2 = uVar4 + 1;
  } while (*pcVar1 != 0);
  if (dst_total_len != uVar3) {
    uVar2 = dst_total_len + ~uVar3;
    if (uVar4 <= dst_total_len + ~uVar3) {
      uVar2 = uVar4;
    }
    if (uVar2 != 0) {
      pcVar1 = src + -1;
      pcVar5 = dst + (uVar3 - 1);
      uVar7 = uVar2;
      do {
        pcVar1 = pcVar1 + 1;
        pcVar5 = pcVar5 + 1;
        *pcVar5 = *pcVar1;
        uVar7 = uVar7 - 1;
      } while (uVar7 != 0);
    }
    dst[uVar2 + uVar3] = 0;
  }
  return uVar4 + uVar3;
}

