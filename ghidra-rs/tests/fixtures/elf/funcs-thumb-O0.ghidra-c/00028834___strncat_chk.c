
u8 * __strncat_chk(u8 *dest,u8 *src,usize n,usize dest_n)

{
  code *pcVar1;
  uint uVar2;
  int iVar3;
  usize uVar4;
  
                    /* Unresolved local var: usize avail@[???]
                       Unresolved local var: usize dest_end@[???]
                       Unresolved local var: usize i@[???] */
  if (dest_n != 0) {
    uVar4 = 0;
    do {
      if (dest[uVar4] == 0) {
        uVar2 = 0;
        if (n == 0) goto LAB_000288b4;
        goto LAB_0002887c;
      }
      uVar4 = uVar4 + 1;
    } while (uVar4 != dest_n);
  }
  goto LAB_00028864;
  while( true ) {
    dest[uVar4 + uVar2] = src[uVar2];
    iVar3 = (uVar4 - dest_n) + uVar2;
    uVar2 = uVar2 + 1;
    if ((iVar3 == -1) || (n <= uVar2)) break;
LAB_0002887c:
    if (src[uVar2] == 0) goto LAB_000288b4;
  }
  if ((uVar4 - dest_n) + uVar2 != 0) {
LAB_000288b4:
    dest[uVar4 + uVar2] = 0;
    return dest;
  }
LAB_00028864:
                    /* WARNING: Does not return */
  pcVar1 = (code *)software_udf(0xfdee,0x28864);
  (*pcVar1)();
}

