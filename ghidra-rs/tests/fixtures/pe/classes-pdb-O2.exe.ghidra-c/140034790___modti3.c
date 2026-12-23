
ulong128 * __cdecl __modti3(ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong local_28;
  ulonglong local_20;
  
  uVar2 = (longlong)*(ulonglong *)((longlong)__return_storage_ptr__ + 8) >> 0x3f;
  uVar1 = (ulonglong)*__return_storage_ptr__ ^ uVar2;
  uVar4 = (longlong)*(ulonglong *)((longlong)param_1 + 8) >> 0x3f;
  uVar3 = (ulonglong)*param_1 ^ uVar4;
  udivmod__func_184((ulong128 *)(uVar1 - uVar2),
                    (ulong128 *)
                    (((*(ulonglong *)((longlong)__return_storage_ptr__ + 8) ^ uVar2) - uVar2) -
                    (ulonglong)(uVar1 < uVar2)),(ulong128 *)(uVar3 - uVar4),
                    (ulong128 *)
                    (((*(ulonglong *)((longlong)param_1 + 8) ^ uVar4) - uVar4) -
                    (ulonglong)(uVar3 < uVar4)));
  return (ulong128 *)(((local_20 ^ uVar2) - uVar2) - (ulonglong)((local_28 ^ uVar2) < uVar2));
}

