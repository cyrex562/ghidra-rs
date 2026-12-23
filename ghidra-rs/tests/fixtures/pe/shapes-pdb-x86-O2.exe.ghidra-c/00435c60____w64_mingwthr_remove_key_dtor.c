
int __cdecl ___w64_mingwthr_remove_key_dtor(ulong param_1)

{
  __mingwthr_key *p_Var1;
  __mingwthr_key *p_Var2;
  
  if (__mingwthr_cs_init != 0) {
    EnterCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    if (key_dtor_list != (__mingwthr_key *)0x0) {
      p_Var2 = (__mingwthr_key *)0x0;
      p_Var1 = key_dtor_list;
      if (key_dtor_list->key != param_1) {
        do {
          p_Var2 = p_Var1;
          p_Var1 = p_Var2->next;
          if (p_Var1 == (__mingwthr_key *)0x0) goto LAB_00435ccc;
        } while (p_Var1->key != param_1);
      }
      if (p_Var2 == (__mingwthr_key *)0x0) {
        key_dtor_list = p_Var1->next;
      }
      else {
        p_Var2->next = p_Var1->next;
      }
      free(p_Var1);
    }
LAB_00435ccc:
    LeaveCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
  }
  return 0;
}

