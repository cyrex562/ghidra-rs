
DWORD FUN_14004f7b0(PINIT_ONCE param_1,PVOID param_2)

{
  BOOL BVar1;
  DWORD DVar2;
  
  BVar1 = InitOnceExecuteOnce(param_1,FUN_14004f7f0,param_2,(LPVOID *)0x0);
  if (BVar1 == 0) {
                    /* WARNING: Could not recover jumptable at 0x00014004f7de. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    DVar2 = GetLastError();
    return DVar2;
  }
  return 0;
}

