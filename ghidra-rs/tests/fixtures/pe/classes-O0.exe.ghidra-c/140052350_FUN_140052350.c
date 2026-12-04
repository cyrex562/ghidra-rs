
DWORD FUN_140052350(undefined8 *param_1)

{
  DWORD DVar1;
  BOOL BVar2;
  
  DVar1 = WaitForSingleObjectEx((HANDLE)*param_1,0xffffffff,0);
  if (DVar1 != 0xffffffff) {
    BVar2 = CloseHandle((HANDLE)*param_1);
    if (BVar2 != 0) {
      return 0;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x000140052390. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  DVar1 = GetLastError();
  return DVar1;
}

