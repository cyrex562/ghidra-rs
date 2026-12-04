
DWORD FUN_14004fa20(DWORD param_1,PVOID param_2)

{
  BOOL BVar1;
  DWORD DVar2;
  
  BVar1 = FlsSetValue(param_1,param_2);
  if (BVar1 == 0) {
                    /* WARNING: Could not recover jumptable at 0x00014004fa41. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    DVar2 = GetLastError();
    return DVar2;
  }
  return 0;
}

