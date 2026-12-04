
void FUN_140011ac0(longlong *param_1,uint param_2)

{
  longlong lVar1;
  longlong lVar2;
  PRUNTIME_FUNCTION p_Var3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  undefined1 auVar7 [16];
  
  lVar2 = (**(code **)(*param_1 + 0x18))(param_1,0xffffffff);
  if (lVar2 != 0) {
    lVar2 = lVar2 - (ulonglong)(param_2 & 0xff);
    p_Var3 = RtlLookupFunctionEntry
                       (lVar2 - 1,(PDWORD64)(param_1 + 0xc),(PUNWIND_HISTORY_TABLE)param_1[0x13]);
    param_1[0xd] = (longlong)p_Var3;
    if (p_Var3 != (PRUNTIME_FUNCTION)0x0) {
      lVar1 = param_1[0xc];
      *(undefined1 (*) [16])(param_1 + 6) = (undefined1  [16])0x0;
      param_1[8] = 0xc00000000;
      param_1[9] = (longlong)p_Var3;
      param_1[10] = lVar1;
      uVar5._0_4_ = p_Var3->BeginAddress;
      uVar5._4_4_ = p_Var3->EndAddress;
      auVar7._8_4_ = (int)lVar1;
      auVar7._0_8_ = lVar1;
      auVar7._12_4_ = (int)((ulonglong)lVar1 >> 0x20);
      param_1[2] = lVar1 + (uVar5 & 0xffffffff);
      param_1[3] = auVar7._8_8_ + (uVar5 >> 0x20);
      if (lVar2 != param_1[0xb]) {
        if ((*(byte *)(lVar1 + (ulonglong)p_Var3->UnwindData) & 0x18) == 0) {
          *(undefined1 (*) [16])(param_1 + 4) = (undefined1  [16])0x0;
        }
        else {
          lVar4 = (ulonglong)p_Var3->UnwindData + lVar1;
          uVar5 = (ulonglong)(*(byte *)(lVar4 + 2) + 1 & 0xfffffffe);
          lVar6 = lVar4 + uVar5 * 2 + 8;
          param_1[4] = lVar6;
          param_1[0x12] = lVar6;
          uVar5 = (ulonglong)*(uint *)(lVar4 + 4 + uVar5 * 2);
          param_1[0x11] = lVar1 + uVar5;
          if (uVar5 == 0) {
            param_1[5] = 0;
          }
          else {
            param_1[5] = (longlong)FUN_140011330;
          }
        }
      }
      param_1[0xb] = lVar2;
      return;
    }
  }
  *(undefined1 *)(param_1 + 0xcb) = 1;
  return;
}

