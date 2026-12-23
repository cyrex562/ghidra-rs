
float10 * __cdecl __fmodx(float10 *__return_storage_ptr__,float10 param_1,float10 param_2)

{
  float10 *pfVar1;
  
  pfVar1 = fmod_f80(__return_storage_ptr__,param_1,param_2);
  return pfVar1;
}

