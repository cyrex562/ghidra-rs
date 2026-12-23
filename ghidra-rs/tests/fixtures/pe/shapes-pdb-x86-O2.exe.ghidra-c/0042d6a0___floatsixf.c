
float10 * __cdecl __floatsixf(float10 *__return_storage_ptr__,int param_1)

{
  int iVar1;
  float10 *in_EAX;
  float10 *pfVar2;
  
  if (__return_storage_ptr__ != (float10 *)0x0) {
    pfVar2 = (float10 *)-(int)__return_storage_ptr__;
    if (-(int)__return_storage_ptr__ < 0) {
      pfVar2 = __return_storage_ptr__;
    }
    iVar1 = 0x1f;
    if (pfVar2 != (float10 *)0x0) {
      for (; (uint)pfVar2 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    in_EAX = (float10 *)(iVar1 + 0x3fff + (((uint)pfVar2 >> 1) >> ((byte)iVar1 & 0x1f)));
  }
  return in_EAX;
}

