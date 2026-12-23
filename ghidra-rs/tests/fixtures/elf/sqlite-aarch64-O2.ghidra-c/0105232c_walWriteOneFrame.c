
void walWriteOneFrame(undefined8 *param_1,long param_2,undefined8 param_3,long param_4)

{
  uint uVar1;
  ulong uVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  ulong uVar8;
  undefined1 *puVar9;
  undefined1 auStack_58 [24];
  
  lVar6 = *(long *)(param_2 + 8);
  puVar9 = auStack_58;
  walEncodeFrame(*param_1,*(undefined4 *)(param_2 + 0x30),param_3,lVar6,auStack_58);
  lVar5 = param_1[2];
  lVar7 = param_4 + 0x18;
  iVar3 = 0x18;
  uVar2 = lVar5 - param_4;
  if ((uVar2 != 0 && param_4 <= lVar5) && (lVar5 <= lVar7)) {
    iVar3 = (**(code **)(*(long *)param_1[1] + 0x18))
                      ((long *)param_1[1],auStack_58,uVar2 & 0xffffffff,param_4);
    if (iVar3 != 0) {
      return;
    }
    iVar4 = (int)uVar2;
    if ((*(uint *)(param_1 + 3) & 3) == 0) {
      iVar3 = 0;
    }
    else {
      iVar3 = (**(code **)(*(long *)param_1[1] + 0x28))
                        ((long *)param_1[1],*(uint *)(param_1 + 3) & 3);
    }
    if ((iVar4 == 0x18) || (iVar3 != 0)) goto LAB_0105240c;
    iVar3 = 0x18 - iVar4;
    param_4 = iVar4 + param_4;
    puVar9 = auStack_58 + iVar4;
  }
  iVar3 = (**(code **)(*(long *)param_1[1] + 0x18))((long *)param_1[1],puVar9,iVar3,param_4);
LAB_0105240c:
  if (iVar3 != 0) {
    return;
  }
  lVar5 = param_1[2];
  iVar3 = *(int *)((long)param_1 + 0x1c);
  uVar8 = (ulong)iVar3;
  uVar2 = lVar5 - lVar7;
  if ((uVar2 != 0 && lVar7 <= lVar5) && (lVar5 <= (long)(lVar7 + uVar8))) {
    iVar4 = (**(code **)(*(long *)param_1[1] + 0x18))
                      ((long *)param_1[1],lVar6,uVar2 & 0xffffffff,lVar7);
    if (iVar4 != 0) {
      return;
    }
    iVar4 = (int)uVar2;
    uVar1 = iVar3 - iVar4;
    uVar8 = (ulong)uVar1;
    if ((*(uint *)(param_1 + 3) & 3) == 0) {
      iVar3 = 0;
    }
    else {
      iVar3 = (**(code **)(*(long *)param_1[1] + 0x28))
                        ((long *)param_1[1],*(uint *)(param_1 + 3) & 3);
    }
    if (uVar1 == 0) {
      return;
    }
    if (iVar3 != 0) {
      return;
    }
    lVar7 = iVar4 + lVar7;
    lVar6 = lVar6 + iVar4;
  }
  (**(code **)(*(long *)param_1[1] + 0x18))((long *)param_1[1],lVar6,uVar8 & 0xffffffff,lVar7);
  return;
}

