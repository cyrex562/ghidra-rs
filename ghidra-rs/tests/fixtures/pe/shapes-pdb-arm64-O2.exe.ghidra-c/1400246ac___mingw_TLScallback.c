
int __mingw_TLScallback(void *param_1,ulong param_2,void *param_3)

{
  DWORD DVar1;
  LPVOID pvVar2;
  code *pcVar3;
  __mingwthr_key *p_Var4;
  __mingwthr_key *p_Var5;
  
  if ((int)param_2 < 2) {
    if (param_2 != 0) {
      if (param_2 != 1) {
        return 1;
      }
      if (__mingwthr_cs_init == 0) {
        InitializeCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
      }
      __mingwthr_cs_init = 1;
      return 1;
    }
    if (__mingwthr_cs_init != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
      for (p_Var4 = key_dtor_list; p_Var4 != (__mingwthr_key *)0x0; p_Var4 = p_Var4->next) {
        pvVar2 = TlsGetValue(p_Var4->key);
        DVar1 = GetLastError();
        if ((DVar1 == 0) && (pvVar2 != (LPVOID)0x0)) {
          (*p_Var4->dtor)(pvVar2);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    }
    if (__mingwthr_cs_init != 1) {
      return 1;
    }
    __mingwthr_cs_init = 1;
    pcVar3 = DeleteCriticalSection_exref;
    p_Var4 = key_dtor_list;
    while (DeleteCriticalSection_exref = pcVar3, p_Var4 != (__mingwthr_key *)0x0) {
      p_Var5 = p_Var4->next;
      free(p_Var4);
      pcVar3 = DeleteCriticalSection_exref;
      p_Var4 = p_Var5;
    }
    key_dtor_list = (__mingwthr_key *)0x0;
    __mingwthr_cs_init = 0;
  }
  else {
    if (param_2 == 2) {
      _fpreset();
      return 1;
    }
    if (param_2 != 3) {
      return 1;
    }
    if (__mingwthr_cs_init == 0) {
      return 1;
    }
    EnterCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    pcVar3 = LeaveCriticalSection_exref;
    for (p_Var4 = key_dtor_list; LeaveCriticalSection_exref = pcVar3,
        p_Var4 != (__mingwthr_key *)0x0; p_Var4 = p_Var4->next) {
      pvVar2 = TlsGetValue(p_Var4->key);
      DVar1 = GetLastError();
      if ((DVar1 == 0) && (pvVar2 != (LPVOID)0x0)) {
        (*p_Var4->dtor)(pvVar2);
      }
      pcVar3 = LeaveCriticalSection_exref;
    }
  }
  (*pcVar3)(&__mingwthr_cs);
  return 1;
}

