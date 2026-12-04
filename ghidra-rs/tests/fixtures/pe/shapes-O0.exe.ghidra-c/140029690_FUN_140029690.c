
undefined8 FUN_140029690(undefined8 param_1,undefined4 param_2)

{
  DWORD *pDVar1;
  DWORD *pDVar2;
  DWORD DVar3;
  LPVOID pvVar4;
  
  switch(param_2) {
  case 0:
    if (DAT_1400370f0 != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1400370c8);
      for (pDVar1 = DAT_140038150; pDVar1 != (DWORD *)0x0; pDVar1 = *(DWORD **)(pDVar1 + 4)) {
        pvVar4 = TlsGetValue(*pDVar1);
        DVar3 = GetLastError();
        if ((DVar3 == 0) && (pvVar4 != (LPVOID)0x0)) {
          (**(code **)(pDVar1 + 2))(pvVar4);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1400370c8);
    }
    if (DAT_1400370f0 == 1) {
      DAT_1400370f0 = 1;
      pDVar1 = DAT_140038150;
      while (pDVar1 != (DWORD *)0x0) {
        pDVar2 = *(DWORD **)(pDVar1 + 4);
        free(pDVar1);
        pDVar1 = pDVar2;
      }
      DAT_140038150 = (DWORD *)0x0;
      DAT_1400370f0 = 0;
      DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_1400370c8);
    }
    break;
  case 1:
    if (DAT_1400370f0 == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_1400370c8);
    }
    DAT_1400370f0 = 1;
    break;
  case 2:
    FUN_140002770();
    break;
  case 3:
    if (DAT_1400370f0 != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1400370c8);
      for (pDVar1 = DAT_140038150; pDVar1 != (DWORD *)0x0; pDVar1 = *(DWORD **)(pDVar1 + 4)) {
        pvVar4 = TlsGetValue(*pDVar1);
        DVar3 = GetLastError();
        if ((DVar3 == 0) && (pvVar4 != (LPVOID)0x0)) {
          (**(code **)(pDVar1 + 2))(pvVar4);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1400370c8);
    }
  }
  return 1;
}

