
undefined8 FUN_140029c20(undefined8 param_1,undefined4 param_2)

{
  DWORD *pDVar1;
  DWORD *pDVar2;
  DWORD DVar3;
  LPVOID pvVar4;
  
  switch(param_2) {
  case 0:
    if (DAT_140038208 != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
      for (pDVar1 = DAT_140039250; pDVar1 != (DWORD *)0x0; pDVar1 = *(DWORD **)(pDVar1 + 4)) {
        pvVar4 = TlsGetValue(*pDVar1);
        DVar3 = GetLastError();
        if ((DVar3 == 0) && (pvVar4 != (LPVOID)0x0)) {
          (**(code **)(pDVar1 + 2))(pvVar4);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
    }
    if (DAT_140038208 == 1) {
      DAT_140038208 = 1;
      pDVar1 = DAT_140039250;
      while (pDVar1 != (DWORD *)0x0) {
        pDVar2 = *(DWORD **)(pDVar1 + 4);
        free(pDVar1);
        pDVar1 = pDVar2;
      }
      DAT_140039250 = (DWORD *)0x0;
      DAT_140038208 = 0;
      DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
    }
    break;
  case 1:
    if (DAT_140038208 == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
    }
    DAT_140038208 = 1;
    break;
  case 2:
    FUN_140002c90();
    break;
  case 3:
    if (DAT_140038208 != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
      for (pDVar1 = DAT_140039250; pDVar1 != (DWORD *)0x0; pDVar1 = *(DWORD **)(pDVar1 + 4)) {
        pvVar4 = TlsGetValue(*pDVar1);
        DVar3 = GetLastError();
        if ((DVar3 == 0) && (pvVar4 != (LPVOID)0x0)) {
          (**(code **)(pDVar1 + 2))(pvVar4);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
    }
  }
  return 1;
}

