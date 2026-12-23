
void FUN_140006470(undefined8 *param_1,uint param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  undefined8 uStack_28;
  
  uStack_28 = 0x14000647e;
  uVar2 = FUN_1400d2f40();
  lVar1 = -uVar2;
  if ((int)param_2 < 1) {
                    /* WARNING: Could not recover jumptable at 0x0001400064ec. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*(code *)PTR_OutputDebugStringA_14011c6c8)(param_1);
    return;
  }
  uVar2 = 0xffb;
  if (param_2 < 0xffb) {
    uVar2 = (ulonglong)param_2;
  }
  *(undefined8 *)((longlong)&uStack_28 + lVar1) = 0x1400064b6;
  FUN_1400d1de0((undefined1 (*) [16])((longlong)register0x00000020 + uVar2 + lVar1),0,0xffc - uVar2)
  ;
  *(undefined8 *)((longlong)&uStack_28 + lVar1) = 0x1400064c8;
  FUN_1400d2d90((undefined8 *)((longlong)register0x00000020 + lVar1),param_1,uVar2);
  *(undefined8 *)((longlong)&uStack_28 + lVar1) = 0x1400064d1;
  (*(code *)PTR_OutputDebugStringA_14011c6c8)((undefined8 *)((longlong)register0x00000020 + lVar1));
  return;
}

