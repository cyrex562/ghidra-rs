
void swab(anyopaque *src_ptr,anyopaque *dest_ptr,isize n)

{
  undefined1 uVar1;
  undefined1 *puVar2;
  undefined1 *puVar3;
  longlong lVar4;
  
                    /* Unresolved local var: u8 * src@[???]
                       Unresolved local var: u8 * dest@[???]
                       Unresolved local var: isize i@[???] */
  if (1 < n) {
    lVar4 = (((ulonglong)(uint)n - 2 & 0xffffffff) >> 1) + 1;
    puVar2 = src_ptr + -1;
    puVar3 = dest_ptr + -2;
    do {
      uVar1 = puVar2[1];
      puVar3[2] = puVar2[2];
      puVar3[3] = uVar1;
      lVar4 = lVar4 + -1;
      puVar2 = puVar2 + 2;
      puVar3 = puVar3 + 2;
    } while (lVar4 != 0);
  }
  return;
}

