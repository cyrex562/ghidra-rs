
c_char * sqlite3_filename_journal(c_char *param_1)

{
  usize uVar1;
  c_char *pcVar2;
  c_char *s;
  
  pcVar2 = (c_char *)0x0;
  if (param_1 != (c_char *)0x0) {
    do {
      do {
        pcVar2 = param_1;
        param_1 = pcVar2 + -1;
      } while (*param_1 != 0);
    } while (((pcVar2[-2] != 0) || (pcVar2[-3] != 0)) || (pcVar2[-4] != 0));
    while( true ) {
      uVar1 = strlen(pcVar2);
      s = pcVar2 + (uVar1 & 0x3fffffff) + 1;
      if (*s == 0) break;
      uVar1 = strlen(s);
      pcVar2 = s + (uVar1 & 0x3fffffff) + 1;
    }
    pcVar2 = pcVar2 + (uVar1 & 0x3fffffff) + 2;
  }
  return pcVar2;
}

