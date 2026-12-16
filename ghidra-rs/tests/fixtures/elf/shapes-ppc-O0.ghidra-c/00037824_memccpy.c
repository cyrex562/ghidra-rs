
anyopaque * memccpy(anyopaque *dst,anyopaque *src,c_int value,usize len)

{
  undefined1 *puVar1;
  undefined1 *puVar2;
  undefined4 in_register_00000030;
  ulonglong uVar3;
  byte *pbVar4;
  ulonglong uVar5;
  
                    /* Unresolved local var: u8 * dst_bytes@[???]
                       Unresolved local var: u8 * src_bytes@[???]
                       Unresolved local var: u8 value_u8@[???]
                       Unresolved local var: usize copying_len@[???] */
  if (len == 0) {
    uVar3 = 0;
  }
  else {
    pbVar4 = src + -1;
    uVar3 = 0;
                    /* Unresolved local var: u8 c@[???]
                       Unresolved local var: usize j@[???] */
    uVar5 = CONCAT44(in_register_00000030,len);
    do {
      pbVar4 = pbVar4 + 1;
      if ((uint)*pbVar4 == (value & 0xffU)) goto LAB_00037860;
      uVar3 = uVar3 + 1;
      uVar5 = uVar5 - 1;
    } while (uVar5 != 0);
    uVar3 = CONCAT44(in_register_00000030,len);
LAB_00037860:
    if ((uVar3 & 0xffffffff) != 0) {
      puVar1 = src + -1;
      puVar2 = dst + -1;
      uVar5 = uVar3;
      do {
        puVar1 = puVar1 + 1;
        puVar2 = puVar2 + 1;
        *puVar2 = *puVar1;
        uVar5 = uVar5 - 1;
      } while (uVar5 != 0);
    }
  }
  return dst + (int)uVar3;
}

