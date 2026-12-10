
int table_lookup(uint param_1)

{
  int iVar1;
  size_t sVar2;
  
  iVar1 = *(int *)(&primes + (long)(int)(param_1 & 7) * 4);
  sVar2 = strlen((&names)[(int)(param_1 & 3)]);
  return iVar1 + (int)sVar2;
}

