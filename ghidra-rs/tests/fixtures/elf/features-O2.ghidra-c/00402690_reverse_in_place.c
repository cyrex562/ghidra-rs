
void reverse_in_place(char *param_1)

{
  char cVar1;
  size_t sVar2;
  char *pcVar3;
  char *pcVar4;
  char *pcVar5;
  
  sVar2 = strlen(param_1);
  if (sVar2 >> 1 != 0) {
    pcVar3 = param_1 + (sVar2 - 1);
    pcVar4 = param_1;
    do {
      cVar1 = *pcVar4;
      pcVar5 = pcVar4 + 1;
      *pcVar4 = *pcVar3;
      *pcVar3 = cVar1;
      pcVar3 = pcVar3 + -1;
      pcVar4 = pcVar5;
    } while (pcVar5 != param_1 + (sVar2 >> 1));
  }
  return;
}

