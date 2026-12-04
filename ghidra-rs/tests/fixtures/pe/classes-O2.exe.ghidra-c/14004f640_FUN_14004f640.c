
bool FUN_14004f640(PSRWLOCK param_1)

{
  BOOLEAN BVar1;
  
  BVar1 = TryAcquireSRWLockExclusive(param_1);
  return BVar1 != '\0';
}

