
undefined4 tls_callback_1(undefined4 param_1,int param_2)

{
  LPVOID pvVar1;
  DWORD DVar2;
  code *pcVar3;
  DWORD *pDVar4;
  DWORD *pDVar5;
  
  if (param_2 != 3 && param_2 != 0) {
    return param_1;
  }
  switch(param_2) {
  case 0:
    if (DAT_100360ac != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_10036094);
      for (pDVar4 = DAT_100360d4; pDVar4 != (DWORD *)0x0; pDVar4 = (DWORD *)pDVar4[2]) {
        pvVar1 = TlsGetValue(*pDVar4);
        DVar2 = GetLastError();
        if ((DVar2 == 0) && (pvVar1 != (LPVOID)0x0)) {
          (*(code *)pDVar4[1])(pvVar1);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_10036094);
    }
    if (DAT_100360ac != 1) {
      return 1;
    }
    DAT_100360ac = 1;
    pDVar4 = DAT_100360d4;
    while (pDVar4 != (DWORD *)0x0) {
      pDVar5 = (DWORD *)pDVar4[2];
      free(pDVar4);
      pDVar4 = pDVar5;
    }
    DAT_100360ac = 0;
    DAT_100360d4 = (DWORD *)0x0;
    pcVar3 = (code *)&DeleteCriticalSection_exref;
    goto code_r0x1002b97a;
  case 1:
    if (DAT_100360ac == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_10036094);
    }
    DAT_100360ac = 1;
    break;
  case 2:
    func_0x1002be0a(&DAT_1002b834);
    break;
  case 3:
    if (DAT_100360ac == 0) {
      return 1;
    }
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_10036094);
    for (pDVar4 = DAT_100360d4; pDVar4 != (DWORD *)0x0; pDVar4 = (DWORD *)pDVar4[2]) {
      pvVar1 = TlsGetValue(*pDVar4);
      DVar2 = GetLastError();
      if ((DVar2 == 0) && (pvVar1 != (LPVOID)0x0)) {
        (*(code *)pDVar4[1])(pvVar1);
      }
    }
    pcVar3 = LeaveCriticalSection;
code_r0x1002b97a:
    (**(code **)pcVar3)(&DAT_10036094);
  }
  return 1;
}

