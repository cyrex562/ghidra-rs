
DWORD FUN_1400523a0(undefined8 *param_1)

{
  BOOL BVar1;
  DWORD DVar2;
  
  BVar1 = CloseHandle((HANDLE)*param_1);
  if (BVar1 == 0) {
                    /* WARNING: Could not recover jumptable at 0x0001400523c4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    DVar2 = GetLastError();
    return DVar2;
  }
  return 0;
}

