
__anyopaque memmem(anyopaque *haystack,usize haystack_len,anyopaque *needle,usize needle_len)

{
  anyopaque *paVar1;
  int local_10;
  byte local_c;
  
                    /* Unresolved local var: u8 * haystack_bytes@[???]
                       Unresolved local var: u8 * needle_bytes@[???] */
  find__func_50();
  if ((local_c & 1) == 0) {
    paVar1 = (anyopaque *)0x0;
  }
  else {
    paVar1 = haystack + local_10;
  }
  return paVar1;
}

