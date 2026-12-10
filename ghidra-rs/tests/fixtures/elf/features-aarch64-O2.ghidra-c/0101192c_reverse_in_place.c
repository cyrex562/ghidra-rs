
void reverse_in_place(char *param_1)

{
  char cVar1;
  size_t sVar2;
  ulong uVar3;
  char *pcVar4;
  
  sVar2 = strlen(param_1);
  uVar3 = sVar2 >> 1;
  if (uVar3 != 0) {
    pcVar4 = param_1 + sVar2;
    do {
      pcVar4 = pcVar4 + -1;
      cVar1 = *param_1;
      uVar3 = uVar3 - 1;
      *param_1 = *pcVar4;
      *pcVar4 = cVar1;
      param_1 = param_1 + 1;
    } while (uVar3 != 0);
  }
  return;
}

