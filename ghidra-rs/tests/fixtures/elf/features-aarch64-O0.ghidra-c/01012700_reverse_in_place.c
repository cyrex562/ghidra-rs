
void reverse_in_place(char *param_1)

{
  char cVar1;
  size_t sVar2;
  ulong local_28;
  
  sVar2 = strlen(param_1);
  for (local_28 = 0; local_28 < sVar2 / 2; local_28 = local_28 + 1) {
    cVar1 = param_1[local_28];
    param_1[local_28] = param_1[(sVar2 - 1) - local_28];
    param_1[(sVar2 - 1) - local_28] = cVar1;
  }
  return;
}

