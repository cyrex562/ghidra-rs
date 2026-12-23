
uint FUN_140052260(longlong *param_1,undefined8 *param_2,longlong *param_3,longlong *param_4)

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  uint uVar4;
  longlong local_68;
  longlong *plStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  undefined8 *puStack_40;
  undefined8 local_38;
  undefined8 uStack_30;
  undefined8 local_28;
  
  plVar1 = (longlong *)param_1[1];
  plVar1[1] = *param_1;
  lVar2 = param_2[1];
  *(undefined8 *)(lVar2 + 8) = *param_2;
  plVar1 = *(longlong **)(*plVar1 + 0x48);
  lVar3 = *plVar1;
  if (lVar3 != 0) {
    local_68 = (ulonglong)*(uint *)(lVar2 + 0x40) * (longlong)*(int *)(lVar2 + 0x34);
    param_3 = &local_68;
    uVar4 = (**(code **)(lVar3 + 0x50))(plVar1,0xb);
    if ((uVar4 != 0xc) && (uVar4 != 0)) {
      return uVar4;
    }
  }
  local_38 = 0;
  uStack_30 = 0;
  local_58 = 0;
  local_68 = 0;
  local_28 = 0;
  local_48 = *param_2;
  uStack_50 = 1;
  plStack_60 = param_1;
  puStack_40 = param_2;
  FUN_14000a790(&local_68,0x7fffffff,param_3,param_4);
  uVar4 = FUN_14000c410(&local_68);
  if (uVar4 == 0) {
    *(ushort *)(param_1[1] + 0x28) = *(ushort *)(param_1[1] + 0x28) & 0xfffd;
    uVar4 = 0;
  }
  else {
    lVar2 = *(longlong *)plStack_60[1];
    if (*(char *)(lVar2 + 0x10) == '\0') {
      *(int *)(lVar2 + 0x84) = *(int *)(lVar2 + 0x84) + 1;
      for (lVar3 = *(longlong *)(lVar2 + 0x70); lVar3 != 0; lVar3 = *(longlong *)(lVar3 + 0x40)) {
        *(undefined4 *)(lVar3 + 0x18) = 1;
      }
      FUN_140028b40(*(undefined8 **)(lVar2 + 0x118),0);
    }
  }
  return uVar4;
}

