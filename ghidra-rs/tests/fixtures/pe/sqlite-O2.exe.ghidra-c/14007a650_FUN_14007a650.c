
void FUN_14007a650(ulonglong *param_1,byte *param_2,ulonglong param_3,uint param_4)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  byte *pbVar6;
  longlong lVar7;
  byte bVar8;
  uint uVar9;
  ulonglong uVar10;
  undefined4 uVar11;
  byte *pbVar12;
  int local_40;
  int local_3c;
  
  uVar2 = param_1[2];
  local_3c = 0;
  local_40 = 0;
  if (param_2 == (byte *)0x0) {
    return;
  }
  if (uVar2 == 0) {
    return;
  }
  bVar8 = *param_2;
  uVar11 = (undefined4)param_3;
  if (0x9b < bVar8 - 0x13) goto switchD_14007a6af_caseD_14;
  uVar9 = bVar8 ^ 1;
  switch((uint)bVar8) {
  case 0x13:
    pbVar6 = *(byte **)(param_2 + 0x10);
    break;
  default:
    goto switchD_14007a6af_caseD_14;
  case 0x2b:
  case 0x2c:
    uVar10 = param_3 & 0xffffffff;
    pbVar6 = (byte *)FUN_1400802a0((char *)param_2);
    if (pbVar6 != param_2) {
      FUN_14007a650(param_1,pbVar6,uVar10,param_4);
      goto LAB_14007aa46;
    }
    if (bVar8 == 0x2c) {
      FUN_14007a650(param_1,*(byte **)(param_2 + 0x10),uVar10,param_4);
      FUN_14007a650(param_1,*(byte **)(param_2 + 0x18),uVar10,param_4);
      goto LAB_14007aa46;
    }
    uVar9 = *(int *)((longlong)param_1 + 0x44) - 1;
    *(uint *)((longlong)param_1 + 0x44) = uVar9;
    FUN_140080340(param_1,*(byte **)(param_2 + 0x10),(ulonglong)uVar9,param_4 ^ 0x10);
    FUN_14007a650(param_1,*(byte **)(param_2 + 0x18),uVar10,param_4);
    goto LAB_14007aa41;
  case 0x2d:
  case 0xaa:
    uVar9 = bVar8 == 0x2d ^ 0x35;
    param_4 = 0x80;
  case 0x34:
  case 0x35:
  case 0x36:
  case 0x37:
  case 0x38:
  case 0x39:
    pbVar6 = *(byte **)(param_2 + 0x10);
    bVar8 = *pbVar6;
    if (bVar8 == 0xaf) {
      bVar8 = pbVar6[2];
    }
    pbVar12 = pbVar6;
    if (bVar8 == 0xb0) {
LAB_14007a71a:
      if (1 < **(int **)(pbVar12 + 0x20)) {
switchD_14007a6af_caseD_14:
        if ((*(uint *)(param_2 + 4) & 0x20000001) == 0x20000000) {
          iVar1 = *(int *)(uVar2 + 0x98);
          lVar7 = (longlong)iVar1;
          if (iVar1 < *(int *)(uVar2 + 0x9c)) {
            *(int *)(uVar2 + 0x98) = iVar1 + 1;
            lVar3 = *(longlong *)(uVar2 + 0x90);
            *(undefined8 *)(lVar3 + lVar7 * 0x18) = 0xb;
            *(undefined4 *)(lVar3 + 8 + lVar7 * 0x18) = uVar11;
            *(undefined4 *)(lVar3 + 0xc + lVar7 * 0x18) = 0;
            *(undefined8 *)(lVar3 + 0x10 + lVar7 * 0x18) = 0;
          }
          else {
            FUN_1400535b0(uVar2,0xb,0,uVar11,0);
          }
        }
        else if ((*(uint *)(param_2 + 4) & 0x10000001) != 0x10000000) {
          uVar5 = FUN_140077c70((longlong *)param_1,param_2,&local_3c);
          iVar1 = *(int *)(uVar2 + 0x98);
          lVar7 = (longlong)iVar1;
          if (iVar1 < *(int *)(uVar2 + 0x9c)) {
            *(int *)(uVar2 + 0x98) = iVar1 + 1;
            lVar3 = *(longlong *)(uVar2 + 0x90);
            *(undefined4 *)(lVar3 + lVar7 * 0x18) = 0x14;
            *(undefined4 *)(lVar3 + 4 + lVar7 * 0x18) = uVar5;
            *(undefined4 *)(lVar3 + 8 + lVar7 * 0x18) = uVar11;
            *(uint *)(lVar3 + 0xc + lVar7 * 0x18) = (uint)(param_4 != 0);
            *(undefined8 *)(lVar3 + 0x10 + lVar7 * 0x18) = 0;
          }
          else {
            FUN_1400535b0(uVar2,0x14,uVar5,uVar11,(uint)(param_4 != 0));
          }
        }
        goto LAB_14007aa46;
      }
    }
    else if (bVar8 == 0x89) {
      pbVar12 = *(byte **)(pbVar6 + 0x20);
      goto LAB_14007a71a;
    }
    uVar5 = FUN_140077c70((longlong *)param_1,pbVar6,&local_3c);
    uVar4 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x18),&local_40);
    FUN_140077d90(param_1,*(byte **)(param_2 + 0x10),*(byte **)(param_2 + 0x18),(ulonglong)uVar9,
                  uVar5,uVar4,uVar11,(byte)param_4,*(uint *)(param_2 + 4) >> 9 & 1);
    goto LAB_14007aa46;
  case 0x30:
    FUN_14007a230((longlong *)param_1,(longlong)param_2,uVar11,FUN_14007a650,param_4);
    goto LAB_14007aa46;
  case 0x31:
    if (param_4 != 0) {
      FUN_140079400(param_1,(longlong *)param_2,param_3,param_3 & 0xffffffff);
      goto LAB_14007aa46;
    }
    uVar9 = *(int *)((longlong)param_1 + 0x44) - 1;
    *(uint *)((longlong)param_1 + 0x44) = uVar9;
    FUN_140079400(param_1,(longlong *)param_2,param_3,(ulonglong)uVar9);
LAB_14007aa41:
    FUN_14007a1f0(uVar2,uVar9);
    goto LAB_14007aa46;
  case 0x32:
  case 0x33:
    uVar5 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x10),&local_3c);
    iVar1 = *(int *)(uVar2 + 0x98);
    lVar7 = (longlong)iVar1;
    if (iVar1 < *(int *)(uVar2 + 0x9c)) {
      *(int *)(uVar2 + 0x98) = iVar1 + 1;
      lVar3 = *(longlong *)(uVar2 + 0x90);
      *(char *)(lVar3 + lVar7 * 0x18) = (char)uVar9;
      *(undefined2 *)(lVar3 + 2 + lVar7 * 0x18) = 0;
      *(undefined4 *)(lVar3 + 4 + lVar7 * 0x18) = uVar5;
      *(undefined4 *)(lVar3 + 8 + lVar7 * 0x18) = uVar11;
      *(undefined4 *)(lVar3 + 0xc + lVar7 * 0x18) = 0;
      *(undefined8 *)(lVar3 + 0x10 + lVar7 * 0x18) = 0;
      *(undefined1 *)(lVar3 + 1 + lVar7 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(uVar2,(char)uVar9,uVar5,uVar11,0);
    }
    goto LAB_14007aa46;
  case 0xae:
    lVar7 = *(longlong *)(param_2 + 0x18);
    bVar8 = *(byte *)(lVar7 + 5);
    while ((bVar8 & 0x10) != 0) {
      lVar7 = *(longlong *)(lVar7 + 0x10);
      bVar8 = *(byte *)(lVar7 + 5);
    }
    pbVar6 = *(byte **)(param_2 + 0x10);
    param_4 = (uint)(param_2[2] != 0xaa) << 4;
    if ((*(char *)(*(longlong *)(lVar7 + 8) + 4) != '\0') == (param_2[2] == 0xaa)) {
      FUN_14007a650(param_1,pbVar6,param_3,param_4);
      goto LAB_14007aa46;
    }
  }
  FUN_140080340(param_1,pbVar6,param_3,param_4);
LAB_14007aa46:
  if (local_3c != 0) {
    bVar8 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar8 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar8 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar8 * 4 + 200) = local_3c;
    }
  }
  if (local_40 != 0) {
    bVar8 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar8 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar8 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar8 * 4 + 200) = local_40;
    }
  }
  return;
}

