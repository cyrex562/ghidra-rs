
void FUN_1400777c0(longlong *param_1,longlong param_2,int param_3,undefined4 param_4)

{
  int iVar1;
  longlong *plVar2;
  byte *pbVar3;
  longlong lVar4;
  byte bVar5;
  char cVar6;
  int iVar7;
  uint uVar8;
  ulonglong uVar9;
  longlong lVar10;
  ulonglong *puVar11;
  undefined1 uVar12;
  byte *pbVar13;
  ulonglong local_50;
  undefined8 local_48;
  
  plVar2 = (longlong *)param_1[2];
  if ((*(byte *)(param_2 + 5) & 4) != 0) {
    iVar7 = -*(int *)(param_2 + 8);
    if (param_3 == 0) {
      iVar7 = *(int *)(param_2 + 8);
    }
    iVar1 = (int)plVar2[0x13];
    lVar10 = (longlong)iVar1;
    if (iVar1 < *(int *)((longlong)plVar2 + 0x9c)) {
      *(int *)(plVar2 + 0x13) = iVar1 + 1;
      lVar4 = plVar2[0x12];
      *(undefined4 *)(lVar4 + lVar10 * 0x18) = 0x46;
      *(int *)(lVar4 + 4 + lVar10 * 0x18) = iVar7;
      *(undefined4 *)(lVar4 + 8 + lVar10 * 0x18) = param_4;
      *(undefined4 *)(lVar4 + 0xc + lVar10 * 0x18) = 0;
      *(undefined8 *)(lVar4 + 0x10 + lVar10 * 0x18) = 0;
      return;
    }
    FUN_1400535b0((longlong)plVar2,0x46,iVar7,param_4,0);
    return;
  }
  pbVar3 = *(byte **)(param_2 + 8);
  uVar9 = FUN_14001c740(pbVar3,&local_50);
  iVar7 = (int)uVar9;
  if (((iVar7 == 2) || (iVar7 == 3 && param_3 == 0)) ||
     (uVar9 = -local_50, SBORROW8(0,local_50) && param_3 != 0)) {
    if (pbVar3 == (byte *)0x0) {
      return;
    }
    bVar5 = *pbVar3;
    pbVar13 = &DAT_1401045ae;
    if (bVar5 == 0) {
      cVar6 = '\0';
LAB_140077959:
      if (cVar6 != (&DAT_1400fd2b0)[*pbVar13]) {
        uVar8 = FUN_1400d1d60((longlong)pbVar3);
        FUN_140033c30(pbVar3,(double *)&local_48,uVar8 & 0x3fffffff,1);
        if (param_3 != 0) {
          local_48._7_1_ = local_48._7_1_ ^ 0x80;
        }
        puVar11 = FUN_14001cfd0(*plVar2,8);
        if (puVar11 != (ulonglong *)0x0) {
          *puVar11 = CONCAT17(local_48._7_1_,(undefined7)local_48);
        }
        uVar8 = 0xfffffff3;
        uVar12 = 0x98;
        goto LAB_1400779ed;
      }
    }
    else {
      if (bVar5 != 0x30) {
LAB_140077872:
        cVar6 = (&DAT_1400fd2b0)[bVar5];
        goto LAB_140077959;
      }
      bVar5 = pbVar3[1];
      if (bVar5 == 0) {
        cVar6 = '\0';
        pbVar13 = &DAT_1401045af;
        goto LAB_140077959;
      }
      if ((bVar5 & 0xdf) != 0x58) {
        pbVar13 = &DAT_1401045af;
        goto LAB_140077872;
      }
    }
    FUN_1400117e0(param_1);
  }
  else {
    puVar11 = FUN_14001cfd0(*plVar2,8);
    if (puVar11 != (ulonglong *)0x0) {
      if (iVar7 == 3) {
        uVar9 = 0x8000000000000000;
      }
      if (param_3 != 0) {
        local_50 = uVar9;
      }
      *puVar11 = local_50;
    }
    uVar8 = 0xfffffff2;
    uVar12 = 0x47;
LAB_1400779ed:
    FUN_140073cc0(plVar2,uVar12,0,param_4,0,(longlong *)puVar11,uVar8);
  }
  return;
}

