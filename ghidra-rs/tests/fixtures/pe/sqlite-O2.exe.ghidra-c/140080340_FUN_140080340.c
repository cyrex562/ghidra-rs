
void FUN_140080340(ulonglong *param_1,byte *param_2,ulonglong param_3,uint param_4)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong *plVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  byte *pbVar7;
  longlong lVar8;
  byte bVar9;
  uint uVar10;
  int iVar11;
  undefined4 uVar12;
  ulonglong uVar13;
  byte *pbVar14;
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
  bVar9 = *param_2;
  uVar10 = (uint)bVar9;
  uVar12 = (undefined4)param_3;
  switch(bVar9) {
  case 0x13:
    pbVar7 = *(byte **)(param_2 + 0x10);
    goto LAB_1400806a2;
  default:
    goto switchD_14008039e_caseD_14;
  case 0x2b:
  case 0x2c:
    param_3 = param_3 & 0xffffffff;
    pbVar7 = (byte *)FUN_1400802a0((char *)param_2);
    if (pbVar7 == param_2) {
      if (bVar9 == 0x2c) {
        uVar10 = *(int *)((longlong)param_1 + 0x44) - 1;
        *(uint *)((longlong)param_1 + 0x44) = uVar10;
        FUN_14007a650(param_1,*(byte **)(param_2 + 0x10),(ulonglong)uVar10,param_4 ^ 0x10);
        FUN_140080340(param_1,*(byte **)(param_2 + 0x18),param_3,param_4);
        FUN_14007a1f0(uVar2,uVar10);
        break;
      }
      FUN_140080340(param_1,*(byte **)(param_2 + 0x10),param_3,param_4);
      pbVar7 = *(byte **)(param_2 + 0x18);
    }
LAB_1400807af:
    FUN_140080340(param_1,pbVar7,param_3,param_4);
    break;
  case 0x2d:
  case 0xaa:
    uVar10 = bVar9 == 0x2d | 0x34;
    param_4 = 0x80;
  case 0x34:
  case 0x35:
  case 0x36:
  case 0x37:
  case 0x38:
  case 0x39:
    pbVar7 = *(byte **)(param_2 + 0x10);
    bVar9 = *pbVar7;
    if (bVar9 == 0xaf) {
      bVar9 = pbVar7[2];
    }
    pbVar14 = pbVar7;
    if (bVar9 == 0xb0) {
LAB_140080404:
      if (1 < **(int **)(pbVar14 + 0x20)) {
switchD_14008039e_caseD_14:
        if ((*(uint *)(param_2 + 4) & 0x10000001) == 0x10000000) {
          iVar11 = *(int *)(uVar2 + 0x98);
          lVar8 = (longlong)iVar11;
          if (iVar11 < *(int *)(uVar2 + 0x9c)) {
            *(int *)(uVar2 + 0x98) = iVar11 + 1;
            lVar3 = *(longlong *)(uVar2 + 0x90);
            *(undefined8 *)(lVar3 + lVar8 * 0x18) = 0xb;
            *(undefined4 *)(lVar3 + 8 + lVar8 * 0x18) = uVar12;
            *(undefined4 *)(lVar3 + 0xc + lVar8 * 0x18) = 0;
            *(undefined8 *)(lVar3 + 0x10 + lVar8 * 0x18) = 0;
          }
          else {
            FUN_1400535b0(uVar2,0xb,0,uVar12,0);
          }
        }
        else if ((*(uint *)(param_2 + 4) & 0x20000001) != 0x20000000) {
          uVar6 = FUN_140077c70((longlong *)param_1,param_2,&local_3c);
          iVar11 = *(int *)(uVar2 + 0x98);
          lVar8 = (longlong)iVar11;
          if (iVar11 < *(int *)(uVar2 + 0x9c)) {
            *(int *)(uVar2 + 0x98) = iVar11 + 1;
            lVar3 = *(longlong *)(uVar2 + 0x90);
            *(undefined4 *)(lVar3 + lVar8 * 0x18) = 0x12;
            *(undefined4 *)(lVar3 + 4 + lVar8 * 0x18) = uVar6;
            *(undefined4 *)(lVar3 + 8 + lVar8 * 0x18) = uVar12;
            *(uint *)(lVar3 + 0xc + lVar8 * 0x18) = (uint)(param_4 != 0);
            *(undefined8 *)(lVar3 + 0x10 + lVar8 * 0x18) = 0;
          }
          else {
            FUN_1400535b0(uVar2,0x12,uVar6,uVar12,(uint)(param_4 != 0));
          }
        }
        break;
      }
    }
    else if (bVar9 == 0x89) {
      pbVar14 = *(byte **)(pbVar7 + 0x20);
      goto LAB_140080404;
    }
    uVar6 = FUN_140077c70((longlong *)param_1,pbVar7,&local_3c);
    uVar5 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x18),&local_40);
    FUN_140077d90(param_1,*(byte **)(param_2 + 0x10),*(byte **)(param_2 + 0x18),(ulonglong)uVar10,
                  uVar6,uVar5,uVar12,(byte)param_4,*(uint *)(param_2 + 4) >> 9 & 1);
    break;
  case 0x30:
    FUN_14007a230((longlong *)param_1,(longlong)param_2,uVar12,FUN_140080340,param_4);
    break;
  case 0x31:
    iVar11 = *(int *)((longlong)param_1 + 0x44);
    uVar10 = iVar11 - 1;
    *(uint *)((longlong)param_1 + 0x44) = uVar10;
    uVar13 = param_3 & 0xffffffff;
    if (param_4 == 0) {
      uVar13 = (ulonglong)uVar10;
    }
    FUN_140079400(param_1,(longlong *)param_2,(ulonglong)uVar10,uVar13);
    iVar1 = *(int *)(uVar2 + 0x98);
    lVar8 = (longlong)iVar1;
    if (iVar1 < *(int *)(uVar2 + 0x9c)) {
      *(int *)(uVar2 + 0x98) = iVar1 + 1;
      lVar3 = *(longlong *)(uVar2 + 0x90);
      *(undefined8 *)(lVar3 + lVar8 * 0x18) = 0xb;
      *(undefined4 *)(lVar3 + 8 + lVar8 * 0x18) = uVar12;
      *(undefined4 *)(lVar3 + 0xc + lVar8 * 0x18) = 0;
      *(undefined8 *)(lVar3 + 0x10 + lVar8 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(uVar2,0xb,0,uVar12,0);
    }
    plVar4 = *(longlong **)(uVar2 + 0x18);
    iVar11 = -iVar11;
    if (*(int *)((longlong)plVar4 + 0x44) + (int)plVar4[9] < 0) {
      FUN_14007fcb0(plVar4,uVar2,iVar11);
    }
    else {
      *(undefined4 *)(plVar4[10] + (longlong)iVar11 * 4) = *(undefined4 *)(uVar2 + 0x98);
    }
    break;
  case 0x32:
  case 0x33:
    uVar6 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x10),&local_3c);
    iVar11 = *(int *)(uVar2 + 0x98);
    lVar8 = (longlong)iVar11;
    if (iVar11 < *(int *)(uVar2 + 0x9c)) {
      *(int *)(uVar2 + 0x98) = iVar11 + 1;
      lVar3 = *(longlong *)(uVar2 + 0x90);
      *(byte *)(lVar3 + lVar8 * 0x18) = bVar9;
      *(undefined2 *)(lVar3 + 2 + lVar8 * 0x18) = 0;
      *(undefined4 *)(lVar3 + 4 + lVar8 * 0x18) = uVar6;
      *(undefined4 *)(lVar3 + 8 + lVar8 * 0x18) = uVar12;
      *(undefined4 *)(lVar3 + 0xc + lVar8 * 0x18) = 0;
      *(undefined8 *)(lVar3 + 0x10 + lVar8 * 0x18) = 0;
      *(undefined1 *)(lVar3 + 1 + lVar8 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(uVar2,bVar9,uVar6,uVar12,0);
    }
    break;
  case 0xae:
    lVar8 = *(longlong *)(param_2 + 0x18);
    bVar9 = *(byte *)(lVar8 + 5);
    while ((bVar9 & 0x10) != 0) {
      lVar8 = *(longlong *)(lVar8 + 0x10);
      bVar9 = *(byte *)(lVar8 + 5);
    }
    pbVar7 = *(byte **)(param_2 + 0x10);
    param_4 = (uint)(param_2[2] == 0xaa) << 4;
    if ((*(char *)(*(longlong *)(lVar8 + 8) + 4) != '\0') == (param_2[2] == 0xaa))
    goto LAB_1400807af;
LAB_1400806a2:
    FUN_14007a650(param_1,pbVar7,param_3,param_4);
  }
  if (local_3c != 0) {
    bVar9 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar9 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar9 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar9 * 4 + 200) = local_3c;
    }
  }
  if (local_40 != 0) {
    bVar9 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar9 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar9 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar9 * 4 + 200) = local_40;
    }
  }
  return;
}

