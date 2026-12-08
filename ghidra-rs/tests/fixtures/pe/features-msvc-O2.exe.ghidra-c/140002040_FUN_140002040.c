
void FUN_140002040(char *param_1)

{
  char cVar1;
  size_t sVar2;
  ulonglong uVar3;
  longlong lVar4;
  
  sVar2 = strlen(param_1);
  uVar3 = 0;
  if (sVar2 >> 1 != 0) {
    do {
      cVar1 = param_1[uVar3];
      lVar4 = sVar2 - uVar3;
      param_1[uVar3] = param_1[lVar4 + -1];
      uVar3 = uVar3 + 1;
      param_1[lVar4 + -1] = cVar1;
    } while (uVar3 < sVar2 >> 1);
  }
  return;
}

