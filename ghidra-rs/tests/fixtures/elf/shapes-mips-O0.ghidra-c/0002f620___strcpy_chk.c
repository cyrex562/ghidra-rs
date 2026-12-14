
u8 * __strcpy_chk(u8 *dest,u8 *src,usize dest_n)

{
  usize uVar1;
  u8 *puVar2;
  
                    /* Unresolved local var: usize i@[???] */
  uVar1 = 0;
  if (dest_n == 0) goto LAB_0002f668;
  puVar2 = dest;
  do {
    if (*src == 0) goto LAB_0002f664;
    *puVar2 = *src;
    src = src + 1;
    uVar1 = uVar1 - 1;
    puVar2 = puVar2 + 1;
  } while (-dest_n != uVar1);
  do {
    trap(0);
LAB_0002f664:
    uVar1 = -uVar1;
LAB_0002f668:
  } while (uVar1 == dest_n);
  dest[uVar1] = 0;
  return dest;
}

