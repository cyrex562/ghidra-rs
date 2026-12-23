
ulong128 * __cdecl __multi3(ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar1 = (ulonglong)*__return_storage_ptr__;
  uVar2 = (ulonglong)*param_1;
  uVar3 = (uVar2 & 0xffffffff) * (uVar1 >> 0x20) +
          ((uVar2 & 0xffffffff) * (uVar1 & 0xffffffff) >> 0x20);
  return (ulong128 *)
         (uVar1 * *(longlong *)((longlong)param_1 + 8) +
          uVar2 * *(longlong *)((longlong)__return_storage_ptr__ + 8) +
          (uVar2 >> 0x20) * (uVar1 >> 0x20) + (uVar3 >> 0x20) +
         ((uVar1 & 0xffffffff) * (uVar2 >> 0x20) + (uVar3 & 0xffffffff) >> 0x20));
}

