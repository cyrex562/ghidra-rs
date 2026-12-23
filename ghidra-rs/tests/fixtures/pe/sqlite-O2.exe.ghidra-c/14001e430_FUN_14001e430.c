
undefined8 FUN_14001e430(longlong param_1,undefined4 param_2,ulonglong *param_3)

{
  ulonglong uVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  ulonglong *puVar8;
  ulonglong local_228 [62];
  undefined4 local_34;
  
  uVar5 = 0xc;
  switch(param_2) {
  case 1:
    *(uint *)param_3 = (uint)*(byte *)(param_1 + 0x18);
    break;
  default:
    goto switchD_14001e466_caseD_2;
  case 4:
    *(undefined4 *)param_3 = *(undefined4 *)(param_1 + 0x20);
    break;
  case 5:
    if (*(int *)(param_1 + 0x38) < 1) {
      return 0;
    }
    iVar3 = (*(code *)PTR_GetFileSize_14011c230)(*(undefined8 *)(param_1 + 0x10),&local_34);
    if ((iVar3 != -1) || (uVar4 = (*(code *)PTR_GetLastError_14011c278)(), uVar4 == 0)) {
      if (CONCAT44(local_34,iVar3) < (longlong)*param_3) {
        uVar5 = FUN_14001d8b0(param_1,*param_3);
        return uVar5;
      }
      return 0;
    }
    *(uint *)(param_1 + 0x20) = uVar4;
    local_228[0] = local_228[0] & 0xffffffffffffff00;
    puVar8 = local_228;
    FUN_14001f4e0(uVar4,500,(longlong)puVar8);
    while ((0xd < (byte)*puVar8 || ((0x2401U >> ((byte)*puVar8 & 0x1f) & 1) == 0))) {
      puVar8 = (ulonglong *)((longlong)puVar8 + 1);
    }
    *(byte *)puVar8 = 0;
    FUN_140005f90(0x70a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",2.24676352446307e-319,
                  (ulonglong)uVar4);
    return 0x70a;
  case 6:
    *(int *)(param_1 + 0x38) = (int)*param_3;
    break;
  case 9:
    if ((int)*param_3 < 1) {
      *(int *)param_3 = DAT_14011cc08;
    }
    else {
      DAT_14011cc08 = (int)*param_3;
    }
    if (*(int *)((longlong)param_3 + 4) < 1) {
      *(int *)((longlong)param_3 + 4) = DAT_14011cc0c;
    }
    else {
      DAT_14011cc0c = *(int *)((longlong)param_3 + 4);
    }
    break;
  case 10:
    if ((int)*param_3 < 0) {
      uVar4 = *(uint *)(param_1 + 0x1c) >> 2;
      goto LAB_14001e630;
    }
    if ((int)*param_3 == 0) {
      bVar2 = *(byte *)(param_1 + 0x1c) & 0xfb;
    }
    else {
      bVar2 = *(byte *)(param_1 + 0x1c) | 4;
    }
LAB_14001e6dc:
    *(byte *)(param_1 + 0x1c) = bVar2;
    break;
  case 0xc:
    puVar6 = FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,
                           *(double *)(*(longlong *)(param_1 + 8) + 0x18),(longlong *)param_3,
                           0x1400fa8d0);
    *param_3 = (ulonglong)puVar6;
    break;
  case 0xd:
    if (-1 < (int)*param_3) {
      if ((int)*param_3 == 0) {
        bVar2 = *(byte *)(param_1 + 0x1c) & 0xef;
      }
      else {
        bVar2 = *(byte *)(param_1 + 0x1c) | 0x10;
      }
      goto LAB_14001e6dc;
    }
    uVar4 = *(uint *)(param_1 + 0x1c) >> 4;
LAB_14001e630:
    *(uint *)param_3 = uVar4 & 1;
    break;
  case 0x10:
    local_228[0] = 0;
    uVar5 = FUN_14001fa50(*(longlong *)(param_1 + 8),local_228,param_3,
                          (undefined1 (*) [16])&switchD_14001e466::switchdataD_1400fa8d0);
    if ((int)uVar5 == 0) {
      *param_3 = local_228[0];
      return uVar5;
    }
    return uVar5;
  case 0x12:
    uVar7 = DAT_14011cb58;
    if ((longlong)*param_3 < (longlong)DAT_14011cb58) {
      uVar7 = *param_3;
    }
    uVar1 = *(ulonglong *)(param_1 + 0x58);
    *param_3 = uVar1;
    if (uVar7 == uVar1 || (longlong)uVar7 < 0) {
      return 0;
    }
    if (*(int *)(param_1 + 0x3c) != 0) {
      return 0;
    }
    *(ulonglong *)(param_1 + 0x58) = uVar7;
    if (*(longlong *)(param_1 + 0x50) < 1) {
      return 0;
    }
    FUN_14001f2a0(param_1);
    uVar5 = FUN_14001f680(param_1,0xffffffffffffffff);
    return uVar5;
  case 0x1d:
    *param_3 = *(ulonglong *)(param_1 + 0x10);
  }
  uVar5 = 0;
switchD_14001e466_caseD_2:
  return uVar5;
}

