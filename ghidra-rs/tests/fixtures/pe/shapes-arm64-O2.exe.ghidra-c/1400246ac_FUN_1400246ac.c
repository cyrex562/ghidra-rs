
undefined8 FUN_1400246ac(undefined8 param_1,int param_2)

{
  DWORD DVar1;
  LPVOID pvVar2;
  code *pcVar3;
  DWORD *pDVar4;
  DWORD *pDVar5;
  
  if (param_2 < 2) {
    if (param_2 != 0) {
      if (param_2 != 1) {
        return 1;
      }
      if (DAT_14002f0f0 == 0) {
        InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_14002f0c8);
      }
      DAT_14002f0f0 = 1;
      return 1;
    }
    if (DAT_14002f0f0 != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_14002f0c8);
      for (pDVar4 = DAT_140030150; pDVar4 != (DWORD *)0x0; pDVar4 = *(DWORD **)(pDVar4 + 4)) {
        pvVar2 = TlsGetValue(*pDVar4);
        DVar1 = GetLastError();
        if ((DVar1 == 0) && (pvVar2 != (LPVOID)0x0)) {
          (**(code **)(pDVar4 + 2))(pvVar2);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002f0c8);
    }
    if (DAT_14002f0f0 != 1) {
      return 1;
    }
    DAT_14002f0f0 = 1;
    pcVar3 = DeleteCriticalSection_exref;
    pDVar4 = DAT_140030150;
    while (DeleteCriticalSection_exref = pcVar3, pDVar4 != (DWORD *)0x0) {
      pDVar5 = *(DWORD **)(pDVar4 + 4);
      free(pDVar4);
      pcVar3 = DeleteCriticalSection_exref;
      pDVar4 = pDVar5;
    }
    DAT_140030150 = (DWORD *)0x0;
    DAT_14002f0f0 = 0;
  }
  else {
    if (param_2 == 2) {
      _fpreset();
      return 1;
    }
    if (param_2 != 3) {
      return 1;
    }
    if (DAT_14002f0f0 == 0) {
      return 1;
    }
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_14002f0c8);
    pcVar3 = LeaveCriticalSection_exref;
    for (pDVar4 = DAT_140030150; LeaveCriticalSection_exref = pcVar3, pDVar4 != (DWORD *)0x0;
        pDVar4 = *(DWORD **)(pDVar4 + 4)) {
      pvVar2 = TlsGetValue(*pDVar4);
      DVar1 = GetLastError();
      if ((DVar1 == 0) && (pvVar2 != (LPVOID)0x0)) {
        (**(code **)(pDVar4 + 2))(pvVar2);
      }
      pcVar3 = LeaveCriticalSection_exref;
    }
  }
  (*pcVar3)(&DAT_14002f0c8);
  return 1;
}

