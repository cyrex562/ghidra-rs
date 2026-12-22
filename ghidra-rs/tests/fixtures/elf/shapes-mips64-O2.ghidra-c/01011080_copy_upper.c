
void copy_upper(char *param_1,char *param_2)

{
  char cVar1;
  size_t sVar2;
  char *pcVar3;
  ulong uVar4;
  
  sVar2 = strlen(param_2);
  uVar4 = 1;
  if (1 < sVar2 + 1) {
    uVar4 = sVar2 + 1;
  }
  pcVar3 = param_1 + uVar4;
  do {
    cVar1 = *param_2;
    if ((byte)(cVar1 + 0x9fU) < 0x1a) {
      cVar1 = cVar1 + -0x20;
    }
    *param_1 = cVar1;
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  } while (param_1 != pcVar3);
  return;
}

