
int table_lookup(void)

{
  int iVar1;
  ulonglong in_r3;
  size_t sVar2;
  
  iVar1 = *(int *)(primes + ((uint)((in_r3 & 0xffffffff) << 2) & 0x1c));
  sVar2 = strlen(*(char **)((int)&names + ((uint)((in_r3 & 0xffffffff) << 2) & 0xc)));
  return sVar2 + iVar1;
}

