
void FUN_1400240d0(longlong *param_1,longlong param_2,undefined4 param_3,longlong param_4)

{
  longlong lVar1;
  int iVar2;
  int iVar3;
  longlong lVar4;
  uint *puVar5;
  uint *puVar6;
  int iVar7;
  ulonglong uVar8;
  uint local_58 [8];
  
  puVar5 = *(uint **)(param_2 + 8);
  puVar6 = local_58;
  FUN_140025b20(*param_1,*(undefined4 *)(param_2 + 0x30),param_3,puVar5,puVar6);
  lVar1 = param_1[2];
  uVar8 = lVar1 - param_4;
  lVar4 = param_4 + 0x18;
  iVar2 = 0x18;
  if (lVar1 <= lVar4 && (uVar8 != 0 && param_4 <= lVar1)) {
    iVar3 = (int)uVar8;
    iVar2 = (**(code **)(*(longlong *)param_1[1] + 0x18))
                      ((longlong *)param_1[1],local_58,uVar8 & 0xffffffff,param_4);
    if (iVar2 != 0) {
      return;
    }
    if ((*(uint *)(param_1 + 3) & 3) == 0) {
      iVar2 = 0;
    }
    else {
      iVar2 = (**(code **)(*(longlong *)param_1[1] + 0x28))();
    }
    if ((iVar3 == 0x18) || (iVar2 != 0)) goto LAB_140024135;
    param_4 = param_4 + iVar3;
    iVar2 = 0x18 - iVar3;
    puVar6 = (uint *)((longlong)local_58 + (longlong)iVar3);
  }
  iVar2 = (**(code **)(*(longlong *)param_1[1] + 0x18))((longlong *)param_1[1],puVar6,iVar2,param_4)
  ;
LAB_140024135:
  if (iVar2 != 0) {
    return;
  }
  iVar2 = *(int *)((longlong)param_1 + 0x1c);
  lVar1 = param_1[2];
  uVar8 = lVar1 - lVar4;
  if (lVar1 <= iVar2 + lVar4 && (uVar8 != 0 && lVar4 <= lVar1)) {
    iVar7 = (int)uVar8;
    iVar3 = (**(code **)(*(longlong *)param_1[1] + 0x18))
                      ((longlong *)param_1[1],puVar5,uVar8 & 0xffffffff,lVar4);
    if (iVar3 != 0) {
      return;
    }
    iVar2 = iVar2 - iVar7;
    if ((*(uint *)(param_1 + 3) & 3) == 0) {
      iVar3 = 0;
    }
    else {
      iVar3 = (**(code **)(*(longlong *)param_1[1] + 0x28))();
    }
    if (iVar2 == 0) {
      return;
    }
    if (iVar3 != 0) {
      return;
    }
    lVar4 = lVar4 + iVar7;
    puVar5 = (uint *)((longlong)puVar5 + (longlong)iVar7);
  }
  (**(code **)(*(longlong *)param_1[1] + 0x18))((longlong *)param_1[1],puVar5,iVar2,lVar4);
  return;
}

