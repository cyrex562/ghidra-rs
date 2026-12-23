
char * sqlite3_filename_database(char *param_1)

{
  char *pcVar1;
  
  if (param_1 == (char *)0x0) {
    return (char *)0x0;
  }
  do {
    do {
      pcVar1 = param_1;
      param_1 = pcVar1 + -1;
    } while (*param_1 != '\0');
  } while (((pcVar1[-2] != '\0') || (pcVar1[-3] != '\0')) || (pcVar1[-4] != '\0'));
  return pcVar1;
}

