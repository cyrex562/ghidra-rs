
void reverse_in_place(char *param_1)

{
  char cVar1;
  size_t sVar2;
  ulong local_18;
  
  sVar2 = strlen(param_1);
  for (local_18 = 0; local_18 < sVar2 >> 1; local_18 = local_18 + 1) {
    cVar1 = param_1[local_18];
    param_1[local_18] = param_1[(sVar2 - local_18) + -1];
    param_1[(sVar2 - local_18) + -1] = cVar1;
  }
  return;
}

