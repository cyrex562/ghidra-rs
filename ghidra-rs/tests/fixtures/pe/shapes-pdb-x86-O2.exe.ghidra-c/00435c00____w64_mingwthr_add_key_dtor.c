
int __cdecl ___w64_mingwthr_add_key_dtor(ulong param_1,_func___cdecl_void_void_ptr *param_2)

{
  __mingwthr_key *p_Var1;
  int iVar2;
  
  iVar2 = 0;
  if (__mingwthr_cs_init != 0) {
    p_Var1 = (__mingwthr_key *)calloc(1,0xc);
    if (p_Var1 == (__mingwthr_key *)0x0) {
      iVar2 = -1;
    }
    else {
      p_Var1->key = param_1;
      p_Var1->dtor = param_2;
      EnterCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
      p_Var1->next = key_dtor_list;
      key_dtor_list = p_Var1;
      LeaveCriticalSection((LPCRITICAL_SECTION)&__mingwthr_cs);
    }
  }
  return iVar2;
}

