
c_char * sqlite3_filename_wal(c_char *param_1)

{
  usize uVar1;
  usize uVar2;
  c_char *pcVar3;
  c_char *s;
  
  pcVar3 = (c_char *)0x0;
  if (param_1 != (c_char *)0x0) {
    do {
      do {
        pcVar3 = param_1;
        param_1 = pcVar3 + -1;
      } while (*param_1 != 0);
    } while (((pcVar3[-2] != 0) || (pcVar3[-3] != 0)) || (pcVar3[-4] != 0));
    while( true ) {
      uVar1 = strlen(pcVar3);
      s = pcVar3 + (uVar1 & 0x3fffffff) + 1;
      if (*s == 0) break;
      uVar1 = strlen(s);
      pcVar3 = s + (uVar1 & 0x3fffffff) + 1;
    }
    uVar2 = strlen(pcVar3 + (uVar1 & 0x3fffffff) + 2);
    pcVar3 = pcVar3 + (uVar1 & 0x3fffffff) + 2 + (uVar2 & 0x3fffffff) + 1;
  }
  return pcVar3;
}

