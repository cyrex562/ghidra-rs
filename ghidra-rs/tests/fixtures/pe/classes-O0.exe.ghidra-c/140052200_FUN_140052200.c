
DWORD FUN_140052200(PINIT_ONCE param_1,PVOID param_2)

{
  BOOL BVar1;
  DWORD DVar2;
  
  BVar1 = InitOnceExecuteOnce(param_1,FUN_140052240,param_2,(LPVOID *)0x0);
  if (BVar1 == 0) {
                    /* WARNING: Could not recover jumptable at 0x00014005222e. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    DVar2 = GetLastError();
    return DVar2;
  }
  return 0;
}

