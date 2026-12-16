
u8 * __strncpy_chk(u8 *dest,u8 *src,usize n,usize dest_n)

{
  undefined8 in_r0;
  uint uVar1;
  usize uVar2;
  int iVar3;
  u8 *puVar4;
  u8 *puVar5;
  usize uVar6;
  
                    /* Unresolved local var: usize i@[???] */
  if (dest_n < n) {
    trapWord(0x1f,in_r0,in_r0);
    if (n == 0) goto LAB_000459f8;
    puVar4 = src + -1;
    puVar5 = dest + -1;
    uVar2 = 0;
    uVar6 = n;
    do {
      puVar4 = puVar4 + 1;
      if (*puVar4 == 0) goto LAB_000459fc;
      puVar5[1] = *puVar4;
      puVar5 = puVar5 + 1;
      uVar2 = uVar2 + 1;
      uVar6 = uVar6 - 1;
    } while (uVar6 != 0);
    do {
      trapWord(0x1f,in_r0,in_r0);
LAB_000459f8:
      uVar2 = 0;
LAB_000459fc:
    } while (uVar2 == n);
    dest[uVar2] = 0;
    return dest;
  }
  if (n == 0) {
    uVar1 = 0;
LAB_00045980:
    if (uVar1 < n) {
      iVar3 = n - uVar1;
      puVar4 = dest + (uVar1 - 1);
      do {
        puVar4 = puVar4 + 1;
        *puVar4 = 0;
        iVar3 = iVar3 + -1;
      } while (iVar3 != 0);
    }
  }
  else {
    puVar4 = src + -1;
    puVar5 = dest + -1;
    uVar1 = 0;
    uVar6 = n;
    do {
      puVar4 = puVar4 + 1;
      if (*puVar4 == 0) goto LAB_00045980;
      puVar5[1] = *puVar4;
      puVar5 = puVar5 + 1;
      uVar1 = uVar1 + 1;
      uVar6 = uVar6 - 1;
    } while (uVar6 != 0);
  }
  return dest;
}

