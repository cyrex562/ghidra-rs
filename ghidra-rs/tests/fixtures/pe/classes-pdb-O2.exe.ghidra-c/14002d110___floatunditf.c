
float16 * __cdecl __floatunditf(float16 *__return_storage_ptr__,ulong64 param_1)

{
  longlong lVar1;
  ulonglong uVar2;
  byte bVar3;
  float16 *in_RAX;
  
  if (__return_storage_ptr__ == (float16 *)0x0) {
    return in_RAX;
  }
  lVar1 = 0x3f;
  if (__return_storage_ptr__ != (float16 *)0x0) {
    for (; (ulonglong)__return_storage_ptr__ >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  bVar3 = 0x70 - (char)lVar1;
  uVar2 = 0L << (bVar3 & 0x3f) | (ulonglong)__return_storage_ptr__ >> 0x40 - (bVar3 & 0x3f);
  if ((bVar3 & 0x40) != 0) {
    uVar2 = (longlong)__return_storage_ptr__ << (bVar3 & 0x3f);
  }
  return (float16 *)(uVar2 ^ 0x1000000000000);
}

