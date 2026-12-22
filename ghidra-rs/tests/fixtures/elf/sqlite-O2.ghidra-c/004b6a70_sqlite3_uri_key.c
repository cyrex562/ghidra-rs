
char * sqlite3_uri_key(char *param_1,int param_2)

{
  size_t sVar1;
  
  if ((param_1 != (char *)0x0) && (-1 < param_2)) {
    for (; (param_1[-1] != '\0' ||
           (((param_1[-2] != '\0' || (param_1[-3] != '\0')) || (param_1[-4] != '\0'))));
        param_1 = param_1 + -1) {
    }
    while( true ) {
      sVar1 = strlen(param_1);
      param_1 = param_1 + (ulong)((uint)sVar1 & 0x3fffffff) + 1;
      if (*param_1 == '\0') break;
      if (param_2 == 0) {
        return param_1;
      }
      param_2 = param_2 + -1;
      sVar1 = strlen(param_1);
      param_1 = param_1 + (ulong)((uint)sVar1 & 0x3fffffff) + 1;
    }
  }
  return (char *)0x0;
}

