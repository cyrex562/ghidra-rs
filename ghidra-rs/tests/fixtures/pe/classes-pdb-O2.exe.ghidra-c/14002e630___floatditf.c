
float16 * __cdecl __floatditf(float16 *__return_storage_ptr__,long64 param_1)

{
  longlong lVar1;
  float16 *in_RAX;
  float16 *pfVar2;
  byte bVar3;
  
  if (__return_storage_ptr__ == (float16 *)0x0) {
    return in_RAX;
  }
  pfVar2 = (float16 *)-(longlong)__return_storage_ptr__;
  if (-(longlong)__return_storage_ptr__ < 0) {
    pfVar2 = __return_storage_ptr__;
  }
  lVar1 = 0x3f;
  if (pfVar2 != (float16 *)0x0) {
    for (; (ulonglong)pfVar2 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  bVar3 = 0x70 - (char)lVar1;
  pfVar2 = (float16 *)((longlong)pfVar2 << (bVar3 & 0x3f));
  if ((bVar3 & 0x40) != 0) {
    pfVar2 = (float16 *)0x0;
  }
  return pfVar2;
}

