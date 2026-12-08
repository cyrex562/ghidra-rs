
void FUN_1400024c0(char *param_1)

{
  char cVar1;
  size_t sVar2;
  ulonglong local_20;
  
  sVar2 = strlen(param_1);
  for (local_20 = 0; local_20 < sVar2 / 2; local_20 = local_20 + 1) {
    cVar1 = param_1[local_20];
    param_1[local_20] = param_1[(sVar2 - 1) - local_20];
    param_1[(sVar2 - 1) - local_20] = cVar1;
  }
  return;
}

