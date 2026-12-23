
int __cdecl table_lookup(int param_1)

{
  ulong64 uVar1;
  
  uVar1 = strlen(&DAT_14002a120 + *(int *)(&DAT_14002a120 + (ulonglong)(param_1 & 3) * 4));
  return (int)uVar1 + primes[param_1 & 7];
}

