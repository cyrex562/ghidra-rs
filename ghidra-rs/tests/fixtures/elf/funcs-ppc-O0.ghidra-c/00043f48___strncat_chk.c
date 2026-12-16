
u8 * __strncat_chk(u8 *dest,u8 *src,usize n,usize dest_n)

{
  undefined8 in_r0;
  usize in__r7;
  u8 *puVar1;
  int iVar2;
  uint in__r11;
  usize uVar3;
  
                    /* Unresolved local var: usize avail@[???]
                       Unresolved local var: usize dest_end@[???]
                       Unresolved local var: usize i@[???] */
  if (dest_n != 0) {
    puVar1 = dest + -1;
    in__r11 = 0;
    in__r7 = dest_n;
    uVar3 = dest_n;
    do {
      puVar1 = puVar1 + 1;
      if (*puVar1 == 0) goto LAB_00043f88;
      in__r7 = in__r7 - 1;
      in__r11 = in__r11 + 1;
      uVar3 = uVar3 - 1;
    } while (uVar3 != 0);
  }
  while( true ) {
    trapWord(0x1f,in_r0,in_r0);
LAB_00043f88:
    iVar2 = 0;
    if ((u8 *)n == (u8 *)0x0) break;
    puVar1 = (u8 *)(n + -1);
    if ((u8 *)(~in__r11 + dest_n) <= (u8 *)(n + -1)) {
      puVar1 = (u8 *)(~in__r11 + dest_n);
    }
    src = src + -1;
    n = (usize)(dest + (in__r11 - 1));
    puVar1 = puVar1 + 1;
    iVar2 = 0;
    do {
      src = src + 1;
      dest_n = (usize)*src;
      if (dest_n == 0) goto LAB_00043ff0;
      *(u8 *)(n + 1) = *src;
      n = n + 1;
      in__r7 = in__r7 - 1;
      iVar2 = iVar2 + 1;
      puVar1 = puVar1 + -1;
    } while (puVar1 != (u8 *)0x0);
    if (in__r7 != 0) break;
  }
LAB_00043ff0:
  dest[iVar2 + in__r11] = 0;
  return dest;
}

