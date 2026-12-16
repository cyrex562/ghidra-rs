
u8 * __strcat_chk(u8 *dest,u8 *src,usize dest_n)

{
  undefined8 in_r0;
  int iVar1;
  int iVar2;
  u8 *puVar3;
  u8 *puVar4;
  usize uVar5;
  
                    /* Unresolved local var: usize avail@[???]
                       Unresolved local var: usize dest_end@[???]
                       Unresolved local var: usize i@[???] */
  if (dest_n != 0) {
    puVar4 = dest + -1;
    iVar1 = 0;
    uVar5 = dest_n;
    do {
      puVar4 = puVar4 + 1;
      if (*puVar4 == 0) {
        puVar4 = src + -1;
        iVar2 = dest_n - iVar1;
        dest_n = (usize)(dest + iVar1 + -1);
        goto LAB_0004404c;
      }
      iVar1 = iVar1 + 1;
      uVar5 = uVar5 - 1;
    } while (uVar5 != 0);
  }
  goto LAB_00044068;
  while( true ) {
    *(u8 *)(dest_n + 1) = *puVar4;
    iVar2 = iVar2 + -1;
    dest_n = (usize)puVar3;
    if (iVar2 == 0) break;
LAB_0004404c:
    puVar4 = puVar4 + 1;
    puVar3 = (u8 *)(dest_n + 1);
    if (*puVar4 == 0) goto LAB_0004406c;
  }
LAB_00044068:
  trapWord(0x1f,in_r0,in_r0);
LAB_0004406c:
  *(u8 *)(dest_n + 1) = 0;
  return dest;
}

