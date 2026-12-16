
____0_c_char strstr(c_char *haystack,c_char *needle)

{
  c_char *pcVar1;
  int local_10;
  byte local_c;
  
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar1 = haystack + -1;
  do {
    pcVar1 = pcVar1 + 1;
  } while (*pcVar1 != 0);
                    /* Unresolved local var: usize i@[???] */
  pcVar1 = needle + -1;
  do {
    pcVar1 = pcVar1 + 1;
  } while (*pcVar1 != 0);
  find__func_50();
  if ((local_c & 1) == 0) {
    pcVar1 = (c_char *)0x0;
  }
  else {
    pcVar1 = haystack + local_10;
  }
  return pcVar1;
}

