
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
    if (DAT_004370c0 != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_004370a8);
      for (pDVar4 = DAT_004370f8; pDVar4 != (DWORD *)0x0; pDVar4 = (DWORD *)pDVar4[2]) {
        pvVar1 = TlsGetValue(*pDVar4);
        DVar2 = GetLastError();
        if ((DVar2 == 0) && (pvVar1 != (LPVOID)0x0)) {
          (*(code *)pDVar4[1])(pvVar1);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_004370a8);
    }
    if (DAT_004370c0 != 1) {
      return 1;
    }
    DAT_004370c0 = 1;
    pDVar4 = DAT_004370f8;
    while (pDVar4 != (DWORD *)0x0) {
      pDVar5 = (DWORD *)pDVar4[2];
      free(pDVar4);
      pDVar4 = pDVar5;
    }
    DAT_004370c0 = 0;
    DAT_004370f8 = (DWORD *)0x0;
    pcVar3 = (code *)&DeleteCriticalSection_exref;
    goto code_r0x0042bb3a;
  case 1:
    if (DAT_004370c0 == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_004370a8);
    }
    DAT_004370c0 = 1;
    break;
  case 2:
    _fpreset();
    break;
  case 3:
    if (DAT_004370c0 == 0) {
      return 1;
    }
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_004370a8);
    for (pDVar4 = DAT_004370f8; pDVar4 != (DWORD *)0x0; pDVar4 = (DWORD *)pDVar4[2]) {
      pvVar1 = TlsGetValue(*pDVar4);
      DVar2 = GetLastError();
      if ((DVar2 == 0) && (pvVar1 != (LPVOID)0x0)) {
        (*(code *)pDVar4[1])(pvVar1);
      }
    }
    pcVar3 = LeaveCriticalSection;
code_r0x0042bb3a:
    (**(code **)pcVar3)(&DAT_004370a8);
  }
  return 1;
}

