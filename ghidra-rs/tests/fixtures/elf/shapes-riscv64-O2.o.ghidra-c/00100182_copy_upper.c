
void copy_upper(char *param_1,char *param_2)

{
  size_t sVar1;
  char *pcVar2;
  
  sVar1 = strlen(param_2);
  pcVar2 = param_1 + (ulong)(sVar1 + 1 == 0) + sVar1 + 1;
  do {
    *param_1 = *param_2 + (-((byte)(*param_2 + 0x9fU) < 0x1a) & 0xe0U);
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  } while (param_1 != pcVar2);
  return;
}

