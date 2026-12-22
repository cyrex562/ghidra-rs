
char * sqlite3_uri_parameter(char *param_1,char *param_2)

{
  int iVar1;
  size_t sVar2;
  
  if ((param_1 == (char *)0x0) || (param_2 == (char *)0x0)) {
LAB_004675b4:
    param_1 = (char *)0x0;
  }
  else {
    for (; (param_1[-1] != '\0' ||
           (((param_1[-2] != '\0' || (param_1[-3] != '\0')) || (param_1[-4] != '\0'))));
        param_1 = param_1 + -1) {
    }
    do {
      sVar2 = strlen(param_1);
      param_1 = param_1 + (ulong)((uint)sVar2 & 0x3fffffff) + 1;
      if (*param_1 == '\0') goto LAB_004675b4;
      iVar1 = strcmp(param_1,param_2);
      sVar2 = strlen(param_1);
      param_1 = param_1 + (ulong)((uint)sVar2 & 0x3fffffff) + 1;
    } while (iVar1 != 0);
  }
  return param_1;
}

