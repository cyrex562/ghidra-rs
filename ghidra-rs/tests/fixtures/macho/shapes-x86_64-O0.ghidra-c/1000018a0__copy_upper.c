
void _copy_upper(long param_1,char *param_2)

{
  char cVar1;
  size_t sVar2;
  ulong local_28;
  
  sVar2 = _strlen(param_2);
  for (local_28 = 0; local_28 <= sVar2; local_28 = local_28 + 1) {
    if ((param_2[local_28] < 'a') || ('z' < param_2[local_28])) {
      cVar1 = param_2[local_28];
    }
    else {
      cVar1 = param_2[local_28] + -0x20;
    }
    *(char *)(param_1 + local_28) = cVar1;
  }
  return;
}

