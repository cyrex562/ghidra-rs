
char * sqlite3_filename_journal(char *param_1)

{
  size_t sVar1;
  
  if (param_1 == (char *)0x0) {
    return (char *)0x0;
  }
  for (; (((param_1[-1] != '\0' || (param_1[-2] != '\0')) || (param_1[-3] != '\0')) ||
         (param_1[-4] != '\0')); param_1 = param_1 + -1) {
  }
  while( true ) {
    sVar1 = strlen(param_1);
    param_1 = param_1 + (ulong)((uint)sVar1 & 0x3fffffff) + 1;
    if (*param_1 == '\0') break;
    sVar1 = strlen(param_1);
    param_1 = param_1 + (ulong)((uint)sVar1 & 0x3fffffff) + 1;
  }
  return param_1 + 1;
}

