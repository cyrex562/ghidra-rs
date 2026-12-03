
u8 * __strcpy_chk(u8 *dest,u8 *src,usize dest_n)

{
  usize uVar1;
  
                    /* Unresolved local var: usize i@[???] */
  uVar1 = 0;
  if (dest_n == 0) {
LAB_000289c4:
    if (uVar1 != dest_n) {
      dest[uVar1] = 0;
      return dest;
    }
  }
  else {
    do {
      if (src[uVar1] == 0) goto LAB_000289c4;
      dest[uVar1] = src[uVar1];
      uVar1 = uVar1 + 1;
    } while (dest_n != uVar1);
  }
  software_udf(0xfdee,0x289c0);
  return dest;
}

