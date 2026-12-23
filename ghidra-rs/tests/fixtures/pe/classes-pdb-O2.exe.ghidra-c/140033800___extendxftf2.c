
float16 * __cdecl __extendxftf2(float16 *__return_storage_ptr__,float10 *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ushort uVar3;
  
  uVar1 = *(ulonglong *)__return_storage_ptr__;
  uVar3 = *(ushort *)((longlong)__return_storage_ptr__ + 8) & 0x7fff;
  uVar2 = 0;
  if (uVar1 != 0 || uVar3 != 0) {
    if (uVar3 == 0x7fff) {
      uVar2 = uVar1 >> 0xf | 0x7fff000000000000;
    }
    else if ((longlong)uVar1 < 0) {
      uVar2 = (ulonglong)uVar3 << 0x30 | (uVar1 & 0x7fffffffffff8000) >> 0xf;
    }
    else {
      uVar2 = (uVar1 & 0x7fffffffffff8000) >> 0xf;
    }
  }
  return (float16 *)
         ((ulonglong)(*(ushort *)((longlong)__return_storage_ptr__ + 8) & 0x8000) << 0x30 | uVar2);
}

