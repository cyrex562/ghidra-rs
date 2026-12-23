
int table_lookup(int param_1)

{
  int iVar1;
  ulong64 uVar2;
  
  iVar1 = primes[param_1 & 7];
  uVar2 = strlen(&DAT_140025040 + *(int *)(&DAT_140025040 + (ulonglong)(param_1 & 3) * 4));
  return iVar1 + (int)uVar2;
}

