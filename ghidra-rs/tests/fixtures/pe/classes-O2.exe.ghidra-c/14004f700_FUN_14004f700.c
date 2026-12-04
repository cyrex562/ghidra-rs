
DWORD FUN_14004f700(PCONDITION_VARIABLE param_1,PSRWLOCK param_2,longlong *param_3)

{
  longlong lVar1;
  undefined1 auVar2 [16];
  longlong lVar3;
  BOOL BVar4;
  DWORD DVar5;
  longlong lVar6;
  DWORD DVar7;
  
  lVar3 = param_3[1];
  lVar1 = *param_3;
  lVar6 = FUN_140051d90();
  lVar6 = (lVar1 * 1000000000 + (longlong)(int)lVar3) / 1000 - lVar6;
  auVar2 = SEXT816(lVar6) * SEXT816(0x20c49ba5e353f7cf);
  DVar7 = (int)(auVar2._8_8_ >> 7) - (auVar2._12_4_ >> 0x1f);
  if (lVar6 < 1000) {
    DVar7 = 0;
  }
  BVar4 = SleepConditionVariableSRW(param_1,param_2,DVar7,0);
  DVar7 = 0;
  if (BVar4 == 0) {
    DVar5 = GetLastError();
    DVar7 = 0x8a;
    if (DVar5 != 0x5b4) {
      DVar7 = DVar5;
    }
  }
  return DVar7;
}

