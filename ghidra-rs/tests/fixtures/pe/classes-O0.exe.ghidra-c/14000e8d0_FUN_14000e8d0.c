
undefined8 FUN_14000e8d0(byte *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined8 uVar4;
  longlong *in_RDX;
  longlong *plVar5;
  byte *pbVar6;
  ulonglong in_R8;
  ulonglong uVar7;
  undefined8 in_R9;
  longlong local_50;
  byte local_48;
  undefined4 local_47;
  undefined2 local_43;
  undefined6 local_41;
  undefined1 uStack_3b;
  undefined1 uStack_3a;
  undefined1 uStack_39;
  undefined5 local_38;
  undefined1 uStack_33;
  undefined1 uStack_32;
  undefined1 uStack_31;
  
  local_50 = 0;
  if ((*param_1 & 1) == 0) {
    pbVar6 = param_1 + 2;
  }
  else {
    pbVar6 = *(byte **)(param_1 + 0x10);
  }
  piVar3 = _errno();
  iVar1 = *piVar3;
  piVar3 = _errno();
  *piVar3 = 0;
  plVar5 = &local_50;
  uVar7 = in_R8 & 0xffffffff;
  uVar4 = wcstoull(pbVar6);
  piVar3 = _errno();
  iVar2 = *piVar3;
  *piVar3 = iVar1;
  if (iVar2 == 0x22) {
    local_48 = 0x28;
    local_47 = 0x756f7473;
    local_43 = 0x6c6c;
    local_41 = 0x2074756f203a;
    uStack_3b = 0x6f;
    uStack_3a = 0x66;
    uStack_39 = 0x20;
    local_38 = 0x65676e6172;
    uStack_33 = 0;
                    /* WARNING: Subroutine does not return */
    FUN_14000de90((undefined8 *)&local_47,plVar5,uVar7,in_R9);
  }
  if (local_50 - (longlong)pbVar6 == 0) {
    local_48 = 0x2a;
    local_47 = 0x756f7473;
    local_43 = 0x6c6c;
    local_41 = 0x63206f6e203a;
    uStack_3b = 0x6f;
    uStack_3a = 0x6e;
    uStack_39 = 0x76;
    local_38 = 0x6f69737265;
    uStack_33 = 0x6e;
    uStack_32 = 0;
    uVar4 = FUN_140010890((undefined8 *)&local_47,plVar5,uVar7,in_R9);
    if ((local_48 & 1) != 0) {
      uVar4 = FUN_140007720((void *)CONCAT17(uStack_31,
                                             CONCAT16(uStack_32,CONCAT15(uStack_33,local_38))));
    }
                    /* WARNING: Subroutine does not return */
    FUN_140011400(uVar4,param_2,param_3,param_4);
  }
  if (in_RDX != (longlong *)0x0) {
    *in_RDX = local_50 - (longlong)pbVar6 >> 1;
  }
  return uVar4;
}

