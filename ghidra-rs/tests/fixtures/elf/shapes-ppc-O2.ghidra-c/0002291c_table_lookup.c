
int table_lookup(void)

{
  int iVar1;
  ulonglong in_r3;
  usize uVar2;
  
  iVar1 = *(int *)(primes + ((uint)((in_r3 & 0xffffffff) << 2) & 0x1c));
  uVar2 = strlen(*(c_char **)((int)&names + ((uint)((in_r3 & 0xffffffff) << 2) & 0xc)));
  return uVar2 + iVar1;
}

