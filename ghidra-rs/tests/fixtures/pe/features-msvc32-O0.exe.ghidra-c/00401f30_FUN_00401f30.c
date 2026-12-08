
void __cdecl FUN_00401f30(char *param_1)

{
  char cVar1;
  size_t sVar2;
  uint local_c;
  
  sVar2 = strlen(param_1);
  for (local_c = 0; local_c < sVar2 >> 1; local_c = local_c + 1) {
    cVar1 = param_1[local_c];
    param_1[local_c] = param_1[(sVar2 - 1) - local_c];
    param_1[(sVar2 - 1) - local_c] = cVar1;
  }
  return;
}

