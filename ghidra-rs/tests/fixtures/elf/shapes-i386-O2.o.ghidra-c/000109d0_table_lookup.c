
int table_lookup(uint param_1)

{
  size_t sVar1;
  
  sVar1 = strlen(*(char **)((param_1 & 3) * 4 + 0x109ec));
  return sVar1 + *(int *)((param_1 & 7) * 4 + 0x109e0);
}

