
anyopaque * mempcpy(anyopaque *dst,anyopaque *src,usize len)

{
  undefined1 *puVar1;
  undefined4 in_register_00000028;
  undefined1 *puVar2;
  longlong lVar3;
  
                    /* Unresolved local var: u8 * dst_bytes@[???]
                       Unresolved local var: u8 * src_bytes@[???] */
  if (len != 0) {
    puVar1 = src + -1;
    puVar2 = dst + -1;
    lVar3 = CONCAT44(in_register_00000028,len);
    do {
      puVar1 = puVar1 + 1;
      puVar2 = puVar2 + 1;
      *puVar2 = *puVar1;
      lVar3 = lVar3 + -1;
    } while (lVar3 != 0);
  }
  return dst + len;
}

