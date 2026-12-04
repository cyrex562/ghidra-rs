
void copy_upper(long param_1,char *param_2)

{
  char cVar1;
  size_t sVar2;
  ulong local_18;
  
  sVar2 = strlen(param_2);
  for (local_18 = 0; local_18 <= sVar2; local_18 = local_18 + 1) {
    if ((param_2[local_18] < 'a') || ('z' < param_2[local_18])) {
      cVar1 = param_2[local_18];
    }
    else {
      cVar1 = param_2[local_18] + -0x20;
    }
    *(char *)(local_18 + param_1) = cVar1;
  }
  return;
}

