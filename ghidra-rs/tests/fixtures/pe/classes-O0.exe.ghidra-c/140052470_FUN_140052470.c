
DWORD FUN_140052470(DWORD param_1,PVOID param_2)

{
  BOOL BVar1;
  DWORD DVar2;
  
  BVar1 = FlsSetValue(param_1,param_2);
  if (BVar1 == 0) {
                    /* WARNING: Could not recover jumptable at 0x000140052491. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    DVar2 = GetLastError();
    return DVar2;
  }
  return 0;
}

