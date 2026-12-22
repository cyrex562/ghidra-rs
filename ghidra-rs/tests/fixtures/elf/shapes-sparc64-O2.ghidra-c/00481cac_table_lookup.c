
/* WARNING: Removing unreachable block (ram,0x00481cac) */
/* WARNING: Removing unreachable block (ram,0x00481cf0) */

longlong table_lookup(ulonglong param_1)

{
  int iVar1;
  size_t sVar2;
  
  iVar1 = *(int *)(primes + (param_1 & 7) * 4);
  sVar2 = strlen(names_rel + *(int *)(names_rel + (param_1 & 3) * 4));
  return (longlong)(int)(iVar1 + sVar2);
}

