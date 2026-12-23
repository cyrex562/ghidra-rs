
void bzero(anyopaque *s,usize n)

{
  undefined1 *puVar1;
  undefined4 in_register_00000020;
  longlong lVar2;
  
                    /* Unresolved local var: u8 * s_cast@[???] */
  lVar2 = CONCAT44(in_register_00000020,n);
  if (n != 0) {
    puVar1 = s + -1;
    do {
      puVar1 = puVar1 + 1;
      *puVar1 = 0;
      lVar2 = lVar2 + -1;
    } while (lVar2 != 0);
  }
  return;
}

