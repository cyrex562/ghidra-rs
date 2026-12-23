
void FUN_1400c8510(longlong param_1,undefined8 param_2,longlong *param_3)

{
  int iVar1;
  int *piVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong *puVar6;
  int iVar7;
  uint uVar8;
  
  if ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)*(uint *)(*param_3 + 8) & 0x3f) & 1) != 0) {
    return;
  }
  if ((*(byte *)(*(longlong *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    lVar5 = FUN_14000e330(param_1,0x30);
  }
  else {
    lVar5 = *(longlong *)(*(longlong *)(param_1 + 0x10) + 0x10);
  }
  if (lVar5 == 0) {
    return;
  }
  puVar6 = (ulonglong *)*param_3;
  uVar8 = (uint)puVar6[1];
  if ((~uVar8 & 0x202) == 0) {
    if (((uVar8 & 1) != 0) || (*(char *)((longlong)puVar6 + 10) == '\x01')) goto LAB_1400c8599;
  }
  else if ((uVar8 & 1) != 0) goto LAB_1400c8599;
  FUN_140033110(puVar6,1);
  puVar6 = (ulonglong *)*param_3;
LAB_1400c8599:
  uVar4 = puVar6[1];
  if (((uVar4 & 2) == 0) || (*(char *)((longlong)puVar6 + 10) != '\x01')) {
    if ((uVar4 & 0x10) == 0) {
      iVar7 = 0;
      if ((uVar4 & 1) == 0) {
        iVar7 = FUN_1400330e0(puVar6,1);
      }
    }
    else {
      iVar7 = *(int *)((longlong)puVar6 + 0xc);
      if ((uVar4 & 0x4000) != 0) {
        iVar7 = iVar7 + (int)*puVar6;
      }
    }
  }
  else {
    iVar7 = *(int *)((longlong)puVar6 + 0xc);
  }
  iVar1 = *(int *)(lVar5 + 0x20);
  *(int *)(lVar5 + 0x20) = iVar1 + -1;
  piVar2 = *(int **)(lVar5 + 0x28);
  if (piVar2 == (int *)0x0) {
    iVar7 = iVar7 + *(int *)(lVar5 + 0x24);
  }
  else if (1 < iVar1) {
    iVar7 = iVar7 + *piVar2;
    FUN_1400d2ad0((undefined8 *)piVar2,(undefined8 *)(piVar2 + 1),(ulonglong)(iVar1 - 2) << 2);
  }
  uVar8 = *(int *)(lVar5 + 0x18) - iVar7;
  if (uVar8 == 0 || *(int *)(lVar5 + 0x18) < iVar7) {
    *(undefined4 *)(lVar5 + 0x18) = 0;
  }
  else {
    *(uint *)(lVar5 + 0x18) = uVar8;
    FUN_1400d2ad0(*(undefined8 **)(lVar5 + 8),
                  (undefined8 *)((longlong)iVar7 + (longlong)*(undefined8 **)(lVar5 + 8)),
                  (ulonglong)uVar8);
    if (*(int *)(lVar5 + 0x18) != 0) {
      return;
    }
  }
  *(undefined4 *)(lVar5 + 0x14) = 0;
  lVar3 = *(longlong *)(lVar5 + 0x28);
  if (lVar3 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar7 = (*DAT_14011ca60)(lVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar3);
  }
  *(undefined8 *)(lVar5 + 0x28) = 0;
  return;
}

