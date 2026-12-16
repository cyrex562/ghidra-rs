
void explicit_bzero(anyopaque *ptr,usize len)

{
  undefined1 *puVar1;
  undefined4 in_register_00000020;
  longlong lVar2;
  
                    /* Unresolved local var: u8 * bytes@[???] */
  lVar2 = CONCAT44(in_register_00000020,len);
  if (len != 0) {
    puVar1 = ptr + -1;
    do {
      puVar1 = puVar1 + 1;
      *puVar1 = 0;
      lVar2 = lVar2 + -1;
    } while (lVar2 != 0);
  }
  return;
}

