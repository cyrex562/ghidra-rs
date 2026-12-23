
void FUN_140059d40(longlong *param_1,uint param_2,undefined8 *param_3)

{
  undefined8 *puVar1;
  longlong lVar2;
  byte bVar3;
  uint uVar4;
  byte *pbVar5;
  longlong *plVar6;
  ulonglong uVar7;
  undefined4 uVar8;
  int iVar9;
  byte bVar10;
  
  if (param_3 == (undefined8 *)0x0) {
    return;
  }
  puVar1 = (undefined8 *)*param_3;
  if (puVar1 == (undefined8 *)0x0) {
    return;
  }
  uVar7 = (ulonglong)*(uint *)(param_3 + 1);
  pbVar5 = (byte *)FUN_14001cfd0(*param_1,uVar7 + 1);
  if (pbVar5 == (byte *)0x0) {
    return;
  }
  FUN_1400d2d90((undefined8 *)pbVar5,puVar1,uVar7);
  pbVar5[uVar7] = 0;
  bVar10 = *pbVar5;
  if ((char)(&DAT_1400fd560)[bVar10] < '\0') {
    bVar3 = 0x5d;
    if (bVar10 != 0x5b) {
      bVar3 = bVar10;
    }
    iVar9 = 1;
    uVar7 = 0;
    do {
      bVar10 = pbVar5[iVar9];
      if (pbVar5[iVar9] == bVar3) {
        if (pbVar5[(longlong)iVar9 + 1] != bVar3) goto LAB_140059deb;
        iVar9 = iVar9 + 1;
        bVar10 = bVar3;
      }
      pbVar5[uVar7] = bVar10;
      uVar7 = uVar7 + 1;
      iVar9 = iVar9 + 1;
    } while( true );
  }
LAB_140059df1:
  plVar6 = (longlong *)param_1[2];
  if (plVar6 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar6 = FUN_1400119b0(param_1);
    if (plVar6 != (longlong *)0x0) goto LAB_140059e25;
  }
  else {
LAB_140059e25:
    lVar2 = *param_1;
    if (((*(code **)(lVar2 + 0x1f8) == (code *)0x0) || (*(char *)(lVar2 + 0xc5) != '\0')) ||
       (*(char *)((longlong)param_1 + 0x10c) != '\0')) {
LAB_140059e46:
      FUN_140073cc0(plVar6,0,param_2,0,0,(longlong *)pbVar5,0xfffffff9);
      return;
    }
    uVar4 = (**(code **)(lVar2 + 0x1f8))
                      (*(undefined8 *)(lVar2 + 0x200),0x20,
                       &DAT_14010471c + *(int *)(&DAT_14010471c + (ulonglong)param_2 * 4),pbVar5,0,
                       param_1[0x2a]);
    if (uVar4 == 1) {
      uVar8 = 0x17;
    }
    else {
      if ((uVar4 & 0xfffffffd) == 0) {
        if (uVar4 == 0) goto LAB_140059e46;
        goto LAB_140059ee4;
      }
      uVar8 = 1;
    }
    FUN_1400117e0(param_1);
    *(undefined4 *)(param_1 + 3) = uVar8;
  }
LAB_140059ee4:
  lVar2 = *param_1;
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)pbVar5);
      return;
    }
    if (pbVar5 < *(byte **)(lVar2 + 0x1f0)) {
      if (pbVar5 < *(byte **)(lVar2 + 0x1e0)) {
        if (pbVar5 < *(byte **)(lVar2 + 0x1e8)) goto LAB_140059f25;
        *(undefined8 *)pbVar5 = *(undefined8 *)(lVar2 + 0x1c8);
        *(byte **)(lVar2 + 0x1c8) = pbVar5;
      }
      else {
        *(undefined8 *)pbVar5 = *(undefined8 *)(lVar2 + 0x1d8);
        *(byte **)(lVar2 + 0x1d8) = pbVar5;
      }
      return;
    }
  }
LAB_140059f25:
  if (DAT_14011ca28 != 0) {
    iVar9 = (*DAT_14011ca60)(pbVar5);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140059f57. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(pbVar5);
  return;
LAB_140059deb:
  pbVar5[uVar7 & 0xffffffff] = 0;
  goto LAB_140059df1;
}

