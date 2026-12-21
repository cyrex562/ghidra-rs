
undefined8 FUN_180029150(undefined8 param_1,undefined4 param_2)

{
  DWORD *pDVar1;
  DWORD *pDVar2;
  DWORD DVar3;
  LPVOID pvVar4;
  
  switch(param_2) {
  case 0:
    if (DAT_1800370d0 != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1800370a8);
      for (pDVar1 = DAT_180038148; pDVar1 != (DWORD *)0x0; pDVar1 = *(DWORD **)(pDVar1 + 4)) {
        pvVar4 = TlsGetValue(*pDVar1);
        DVar3 = GetLastError();
        if ((DVar3 == 0) && (pvVar4 != (LPVOID)0x0)) {
          (**(code **)(pDVar1 + 2))(pvVar4);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1800370a8);
    }
    if (DAT_1800370d0 == 1) {
      DAT_1800370d0 = 1;
      pDVar1 = DAT_180038148;
      while (pDVar1 != (DWORD *)0x0) {
        pDVar2 = *(DWORD **)(pDVar1 + 4);
        free(pDVar1);
        pDVar1 = pDVar2;
      }
      DAT_180038148 = (DWORD *)0x0;
      DAT_1800370d0 = 0;
      DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_1800370a8);
    }
    break;
  case 1:
    if (DAT_1800370d0 == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_1800370a8);
    }
    DAT_1800370d0 = 1;
    break;
  case 2:
    FUN_180029760();
    break;
  case 3:
    if (DAT_1800370d0 != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1800370a8);
      for (pDVar1 = DAT_180038148; pDVar1 != (DWORD *)0x0; pDVar1 = *(DWORD **)(pDVar1 + 4)) {
        pvVar4 = TlsGetValue(*pDVar1);
        DVar3 = GetLastError();
        if ((DVar3 == 0) && (pvVar4 != (LPVOID)0x0)) {
          (**(code **)(pDVar1 + 2))(pvVar4);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1800370a8);
    }
  }
  return 1;
}

