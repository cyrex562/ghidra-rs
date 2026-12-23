
int __cdecl ___w64_mingwthr_remove_key_dtor(ulong param_1)

{
  __mingwthr_key *p_Var1;
  __mingwthr_key *_Memory;
  
  if (__mingwthr_cs_init != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    if (key_dtor_list != (__mingwthr_key *)0x0) {
      if (key_dtor_list->key == param_1) {
        p_Var1 = (__mingwthr_key *)0x0;
        _Memory = key_dtor_list;
      }
      else {
        _Memory = key_dtor_list;
        do {
          p_Var1 = _Memory;
          _Memory = p_Var1->next;
          if (_Memory == (__mingwthr_key *)0x0) goto LAB_140035ab2;
        } while (_Memory->key != param_1);
      }
      if (p_Var1 == (__mingwthr_key *)0x0) {
        key_dtor_list = _Memory->next;
      }
      else {
        p_Var1->next = _Memory->next;
      }
      free(_Memory);
    }
LAB_140035ab2:
    LeaveCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
  }
  return 0;
}

