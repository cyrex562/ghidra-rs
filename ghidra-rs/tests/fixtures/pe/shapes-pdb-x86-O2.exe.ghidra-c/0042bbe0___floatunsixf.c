
float10 * __cdecl __floatunsixf(float10 *__return_storage_ptr__,uint param_1)

{
  int iVar1;
  float10 *in_EAX;
  
  if (__return_storage_ptr__ != (float10 *)0x0) {
    iVar1 = 0x1f;
    if (__return_storage_ptr__ != (float10 *)0x0) {
      for (; (uint)__return_storage_ptr__ >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    in_EAX = (float10 *)
             (iVar1 + 0x3fff + (((uint)__return_storage_ptr__ >> 1) >> ((byte)iVar1 & 0x1f)));
  }
  return in_EAX;
}

