
int __cdecl __mingw_TLScallback(void *param_1,ulong param_2,void *param_3)

{
  __mingwthr_key *p_Var1;
  __mingwthr_key *p_Var2;
  DWORD DVar3;
  LPVOID pvVar4;
  
  switch(param_2) {
  case 0:
    if (__mingwthr_cs_init != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
      for (p_Var1 = key_dtor_list; p_Var1 != (__mingwthr_key *)0x0; p_Var1 = p_Var1->next) {
        pvVar4 = TlsGetValue(p_Var1->key);
        DVar3 = GetLastError();
        if ((DVar3 == 0) && (pvVar4 != (LPVOID)0x0)) {
          (*p_Var1->dtor)(pvVar4);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    }
    if (__mingwthr_cs_init == 1) {
      __mingwthr_cs_init = 1;
      p_Var1 = key_dtor_list;
      while (p_Var1 != (__mingwthr_key *)0x0) {
        p_Var2 = p_Var1->next;
        free(p_Var1);
        p_Var1 = p_Var2;
      }
      key_dtor_list = (__mingwthr_key *)0x0;
      __mingwthr_cs_init = 0;
      DeleteCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    }
    break;
  case 1:
    if (__mingwthr_cs_init == 0) {
      InitializeCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    }
    __mingwthr_cs_init = 1;
    break;
  case 2:
    _fpreset();
    break;
  case 3:
    if (__mingwthr_cs_init != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
      for (p_Var1 = key_dtor_list; p_Var1 != (__mingwthr_key *)0x0; p_Var1 = p_Var1->next) {
        pvVar4 = TlsGetValue(p_Var1->key);
        DVar3 = GetLastError();
        if ((DVar3 == 0) && (pvVar4 != (LPVOID)0x0)) {
          (*p_Var1->dtor)(pvVar4);
        }
      }
      LeaveCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    }
  }
  return 1;
}

