
void copy_upper(long param_1,char *param_2)

{
  char cVar1;
  size_t sVar2;
  ulong local_30;
  
  sVar2 = strlen(param_2);
  for (local_30 = 0; local_30 <= sVar2; local_30 = local_30 + 1) {
    if (((byte)param_2[local_30] < 0x61) || (0x7a < (byte)param_2[local_30])) {
      cVar1 = param_2[local_30];
    }
    else {
      cVar1 = param_2[local_30] + -0x20;
    }
    *(char *)(param_1 + local_30) = cVar1;
  }
  return;
}

