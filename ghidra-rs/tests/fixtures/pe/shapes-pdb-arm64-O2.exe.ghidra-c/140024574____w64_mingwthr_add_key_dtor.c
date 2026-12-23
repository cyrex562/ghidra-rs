
int ___w64_mingwthr_add_key_dtor(ulong param_1,_func___cdecl_void_void_ptr *param_2)

{
  __mingwthr_key *p_Var1;
  
  if (__mingwthr_cs_init != 0) {
    p_Var1 = calloc(1,0x18);
    if (p_Var1 == (__mingwthr_key *)0x0) {
      return -1;
    }
    p_Var1->key = param_1;
    p_Var1->dtor = param_2;
    EnterCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    p_Var1->next = key_dtor_list;
    key_dtor_list = p_Var1;
    LeaveCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
  }
  return 0;
}

