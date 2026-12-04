
int FUN_14000aef0(byte *param_1,ulonglong param_2,ulonglong param_3,byte *param_4,byte *param_5,
                 ulonglong param_6)

{
  byte bVar1;
  int iVar2;
  byte *pbVar3;
  byte *pbVar4;
  ulonglong uVar5;
  byte *pbVar6;
  bool bVar7;
  
  bVar7 = (*param_4 & 1) != 0;
  pbVar3 = param_4 + 1;
  if (bVar7) {
    pbVar3 = *(byte **)(param_4 + 0x10);
  }
  pbVar6 = (byte *)(ulonglong)(*param_4 >> 1);
  if (bVar7) {
    pbVar6 = *(byte **)(param_4 + 8);
  }
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar5 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)(param_1 + 8);
  }
  if (param_2 <= uVar5) {
    if (uVar5 - param_2 < param_3) {
      param_3 = uVar5 - param_2;
    }
    param_4 = param_5;
    if (param_5 <= pbVar6) {
      if ((bVar1 & 1) == 0) {
        pbVar4 = param_1 + 1;
      }
      else {
        pbVar4 = *(byte **)(param_1 + 0x10);
      }
      if ((ulonglong)((longlong)pbVar6 - (longlong)param_5) < param_6) {
        param_6 = (longlong)pbVar6 - (longlong)param_5;
      }
      uVar5 = param_3;
      if (param_6 < param_3) {
        uVar5 = param_6;
      }
      iVar2 = FUN_140011c60((longlong)(pbVar4 + param_2),(longlong)(pbVar3 + (longlong)param_5),
                            uVar5);
      if (iVar2 == 0) {
        iVar2 = 0;
        if (param_3 != param_6) {
          iVar2 = (uint)(param_6 <= param_3) * 2 + -1;
        }
      }
      return iVar2;
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000de90((undefined8 *)"string_view::substr",param_2,(ulonglong)bVar1,param_4);
}

