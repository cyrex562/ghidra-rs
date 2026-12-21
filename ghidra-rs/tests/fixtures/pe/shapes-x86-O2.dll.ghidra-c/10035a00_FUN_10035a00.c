
undefined4 __cdecl FUN_10035a00(undefined4 param_1,undefined4 param_2)

{
  DWORD *pDVar1;
  DWORD *pDVar2;
  LPVOID pvVar3;
  DWORD DVar4;
  
  switch(param_2) {
  case 0:
    if (DAT_100400ac != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_10040094);
      for (pDVar1 = DAT_10041104; pDVar1 != (DWORD *)0x0; pDVar1 = (DWORD *)pDVar1[2]) {
        pvVar3 = TlsGetValue(*pDVar1);
        DVar4 = GetLastError();
        if ((DVar4 == 0) && (pvVar3 != (LPVOID)0x0)) {
          (*(code *)pDVar1[1])(pvVar3);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_10040094);
    }
    if (DAT_100400ac == 1) {
      DAT_100400ac = 1;
      pDVar1 = DAT_10041104;
      while (pDVar1 != (DWORD *)0x0) {
        pDVar2 = (DWORD *)pDVar1[2];
        free(pDVar1);
        pDVar1 = pDVar2;
      }
      DAT_10041104 = (DWORD *)0x0;
      DAT_100400ac = 0;
      DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_10040094);
    }
    break;
  case 1:
    if (DAT_100400ac == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_10040094);
    }
    DAT_100400ac = 1;
    break;
  case 2:
    FUN_10035f20();
    break;
  case 3:
    if (DAT_100400ac != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_10040094);
      for (pDVar1 = DAT_10041104; pDVar1 != (DWORD *)0x0; pDVar1 = (DWORD *)pDVar1[2]) {
        pvVar3 = TlsGetValue(*pDVar1);
        DVar4 = GetLastError();
        if ((DVar4 == 0) && (pvVar3 != (LPVOID)0x0)) {
          (*(code *)pDVar1[1])(pvVar3);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_10040094);
    }
  }
  return 1;
}

