
ulong128 * __cdecl __divti3(ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2)

{
  ulonglong uVar1;
  ulong128 *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  uVar5 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  uVar6 = (longlong)uVar5 >> 0x3f;
  uVar4 = (longlong)uVar1 >> 0x3f;
  uVar3 = (ulonglong)*__return_storage_ptr__ ^ uVar6;
  uVar7 = (ulonglong)*param_1 ^ uVar4;
  puVar2 = udivmod__func_184((ulong128 *)(uVar3 - uVar6),
                             (ulong128 *)(((uVar5 ^ uVar6) - uVar6) - (ulonglong)(uVar3 < uVar6)),
                             (ulong128 *)(uVar7 - uVar4),
                             (ulong128 *)(((uVar1 ^ uVar4) - uVar4) - (ulonglong)(uVar7 < uVar4)));
  uVar5 = (longlong)(uVar1 ^ uVar5) >> 0x3f;
  return (ulong128 *)(((ulonglong)puVar2 ^ uVar5) - uVar5);
}

