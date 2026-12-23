
ulong128 * __cdecl
__divmodti4(ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2,ulong128 *param_3)

{
  ulong128 *puVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  ulong128 *puVar7;
  ulong128 *puVar8;
  ulong128 *puVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  
  puVar1 = *(ulong128 **)__return_storage_ptr__;
  uVar2 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uVar3 = *(ulonglong *)((longlong)param_1 + 8);
  uVar11 = (longlong)uVar2 >> 0x3f;
  uVar10 = (longlong)uVar3 >> 0x3f;
  puVar7 = (ulong128 *)
           (((uVar2 ^ uVar11) - uVar11) - (ulonglong)(((ulonglong)puVar1 ^ uVar11) < uVar11));
  uVar4 = (ulonglong)*param_1;
  puVar8 = udivmod__func_184((ulong128 *)(((ulonglong)puVar1 ^ uVar11) - uVar11),puVar7,
                             (ulong128 *)((uVar4 ^ uVar10) - uVar10),
                             (ulong128 *)
                             (((uVar3 ^ uVar10) - uVar10) - (ulonglong)((uVar4 ^ uVar10) < uVar10)))
  ;
  uVar11 = (longlong)(uVar3 ^ uVar2) >> 0x3f;
  uVar10 = ((ulonglong)puVar8 ^ uVar11) - uVar11;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar10;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar4;
  puVar9 = SUB168(auVar5 * auVar6,0);
  *(longlong *)param_2 = (longlong)puVar1 - (longlong)puVar9;
  *(ulonglong *)((longlong)param_2 + 8) =
       (uVar2 - (SUB168(auVar5 * auVar6,8) + uVar3 * uVar10 +
                ((((ulonglong)puVar7 ^ uVar11) - uVar11) -
                (ulonglong)(((ulonglong)puVar8 ^ uVar11) < uVar11)) * uVar4)) -
       (ulonglong)(puVar1 < puVar9);
  return puVar9;
}

