
float16 * __cdecl wcstold(float16 *__return_storage_ptr__,wchar_t *param_1,wchar_t **param_2)

{
  float16 local_28;
  
  __mingw_wcstold(&local_28,param_1,param_2);
  *(unkbyte10 *)__return_storage_ptr__ = local_28._0_10_;
  return __return_storage_ptr__;
}

