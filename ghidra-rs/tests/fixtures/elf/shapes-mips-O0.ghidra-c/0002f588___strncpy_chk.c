
u8 * __strncpy_chk(u8 *dest,u8 *src,usize n,usize dest_n)

{
  uint uVar1;
  usize uVar2;
  u8 *puVar3;
  
                    /* Unresolved local var: usize i@[???] */
  if (dest_n < n) {
    trap(0);
    uVar2 = 0;
    if (n == 0) goto LAB_0002f668;
    puVar3 = dest;
    do {
      if (*src == 0) goto LAB_0002f664;
      *puVar3 = *src;
      src = src + 1;
      uVar2 = uVar2 - 1;
      puVar3 = puVar3 + 1;
    } while (-n != uVar2);
    do {
      trap(0);
LAB_0002f664:
      uVar2 = -uVar2;
LAB_0002f668:
    } while (uVar2 == n);
    dest[uVar2] = 0;
    return dest;
  }
  uVar1 = 0;
  if (n == 0) {
LAB_0002f5e0:
    if (uVar1 < n) {
      puVar3 = dest + uVar1;
      do {
        *puVar3 = 0;
        puVar3 = puVar3 + 1;
      } while (puVar3 != dest + n);
    }
  }
  else {
    puVar3 = dest;
    do {
      if (*src == 0) {
        uVar1 = -uVar1;
        goto LAB_0002f5e0;
      }
      *puVar3 = *src;
      src = src + 1;
      uVar1 = uVar1 - 1;
      puVar3 = puVar3 + 1;
    } while (-n != uVar1);
  }
  return dest;
}

