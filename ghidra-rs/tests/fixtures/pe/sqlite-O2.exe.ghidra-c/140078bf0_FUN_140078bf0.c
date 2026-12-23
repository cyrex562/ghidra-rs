
void FUN_140078bf0(longlong *param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,
                  int param_5,undefined8 *param_6,int param_7)

{
  longlong *plVar1;
  longlong lVar2;
  int iVar3;
  longlong *plVar4;
  
  plVar1 = (longlong *)param_1[2];
  plVar4 = FUN_14001cfd0(*param_1,(longlong)(param_5 * 8 + 0x30));
  if (plVar4 == (longlong *)0x0) {
    if ((*(byte *)((longlong)param_6 + 4) & 0x10) != 0) {
      lVar2 = *param_1;
      if (lVar2 != 0) {
        if (*(longlong *)(lVar2 + 0x300) != 0) {
          FUN_14001cf80(lVar2,(ulonglong)param_6);
          return;
        }
        if (param_6 < *(undefined8 **)(lVar2 + 0x1f0)) {
          if (*(undefined8 **)(lVar2 + 0x1e0) <= param_6) {
            *param_6 = *(undefined8 *)(lVar2 + 0x1d8);
            *(undefined8 **)(lVar2 + 0x1d8) = param_6;
            return;
          }
          if (*(undefined8 **)(lVar2 + 0x1e8) <= param_6) {
            *param_6 = *(undefined8 *)(lVar2 + 0x1c8);
            *(undefined8 **)(lVar2 + 0x1c8) = param_6;
            return;
          }
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(param_6);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x000140078d42. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_14011ca50)(param_6);
      return;
    }
  }
  else {
    *plVar4 = 0;
    plVar4[1] = (longlong)param_6;
    plVar4[3] = 0;
    *(undefined4 *)((longlong)plVar4 + 0x24) = 0;
    *(char *)((longlong)plVar4 + 0x29) = (char)param_5;
    *(int *)(plVar4 + 4) = (int)plVar1[0x13];
    FUN_140073cc0(plVar1,(param_7 == 0) + '@',param_2,param_3,param_4,plVar4,0xfffffff0);
    if (0 < (longlong)(int)plVar1[0x13]) {
      *(ushort *)(plVar1[0x12] + -0x16 + (longlong)(int)plVar1[0x13] * 0x18) =
           (ushort)param_7 & 0x2e;
    }
  }
  return;
}

