
void copy_upper(int param_1,char *param_2)

{
  char cVar1;
  size_t sVar2;
  uint local_10;
  
  sVar2 = strlen(param_2);
  for (local_10 = 0; local_10 <= sVar2; local_10 = local_10 + 1) {
    if ((param_2[local_10] < 'a') || ('z' < param_2[local_10])) {
      cVar1 = param_2[local_10];
    }
    else {
      cVar1 = param_2[local_10] + -0x20;
    }
    *(char *)(param_1 + local_10) = cVar1;
  }
  return;
}

