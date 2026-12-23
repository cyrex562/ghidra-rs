
float16 * __cdecl
__floatuntitf_x86_64_windows(float16 *__return_storage_ptr__,ulong64 param_1,ulong64 param_2)

{
  longlong lVar1;
  longlong lVar2;
  byte bVar3;
  
  if (__return_storage_ptr__ == (float16 *)0x0 && param_1 == 0) {
    return __return_storage_ptr__;
  }
  lVar1 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  lVar2 = 0x3f;
  if (__return_storage_ptr__ != (float16 *)0x0) {
    for (; (ulonglong)__return_storage_ptr__ >> lVar2 == 0; lVar2 = lVar2 + -1) {
    }
  }
  bVar3 = (byte)lVar2 ^ 0x3f | 0x40;
  if (param_1 != 0) {
    bVar3 = (byte)lVar1 ^ 0x3f;
  }
  if (0x70 < (bVar3 ^ 0x7f)) {
    for (; (param_1 & 1) == 0; param_1 = param_1 >> 1 | 0x8000000000000000) {
    }
    lVar1 = 0;
    if (__return_storage_ptr__ != (float16 *)0x0) {
      for (; ((ulonglong)__return_storage_ptr__ >> lVar1 & 1) == 0; lVar1 = lVar1 + 1) {
      }
    }
  }
  return (float16 *)((ulonglong)(bVar3 ^ 0x7f) << 0x30);
}

