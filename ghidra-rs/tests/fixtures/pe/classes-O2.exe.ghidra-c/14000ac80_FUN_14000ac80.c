
int FUN_14000ac80(byte *param_1,ulonglong param_2,ulonglong param_3,byte *param_4,ulonglong param_5,
                 ulonglong param_6)

{
  byte bVar1;
  int iVar2;
  byte *pbVar3;
  byte *pbVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  bool bVar8;
  
  bVar8 = (*param_4 & 1) != 0;
  pbVar3 = param_4 + 2;
  if (bVar8) {
    pbVar3 = *(byte **)(param_4 + 0x10);
  }
  uVar7 = (ulonglong)(*param_4 >> 1);
  if (bVar8) {
    uVar7 = *(ulonglong *)(param_4 + 8);
  }
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar5 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)(param_1 + 8);
  }
  uVar6 = uVar5 - param_2;
  if (param_2 <= uVar5) {
    if (uVar6 < param_3) {
      param_3 = uVar6;
    }
    if (param_5 <= uVar7) {
      if (uVar7 - param_5 < param_6) {
        param_6 = uVar7 - param_5;
      }
      uVar7 = param_3;
      if (param_6 < param_3) {
        uVar7 = param_6;
      }
      if (uVar7 != 0) {
        if ((bVar1 & 1) == 0) {
          pbVar4 = param_1 + 2;
        }
        else {
          pbVar4 = *(byte **)(param_1 + 0x10);
        }
        uVar5 = 0;
        do {
          if (*(ushort *)(pbVar3 + uVar5 * 2 + param_5 * 2) <
              *(ushort *)(pbVar4 + uVar5 * 2 + param_2 * 2)) {
            return 1;
          }
          if (*(ushort *)(pbVar4 + uVar5 * 2 + param_2 * 2) <
              *(ushort *)(pbVar3 + uVar5 * 2 + param_5 * 2)) {
            return -1;
          }
          uVar5 = uVar5 + 1;
        } while (uVar7 != uVar5);
      }
      iVar2 = 0;
      if (param_3 != param_6) {
        iVar2 = (uint)(param_6 <= param_3) * 2 + -1;
      }
      return iVar2;
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000b480((undefined8 *)"string_view::substr",param_2,param_3,uVar6);
}

