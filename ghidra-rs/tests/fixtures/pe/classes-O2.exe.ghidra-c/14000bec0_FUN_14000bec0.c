
undefined8 FUN_14000bec0(byte *param_1,longlong *param_2,ulonglong param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  longlong *plVar6;
  byte *pbVar7;
  ulonglong uVar8;
  undefined8 in_XMM2_Qa;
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
    pbVar7 = param_1 + 2;
  }
  else {
    pbVar7 = *(byte **)(param_1 + 0x10);
  }
  piVar3 = _errno();
  iVar1 = *piVar3;
  piVar3 = _errno();
  *piVar3 = 0;
  plVar6 = &local_50;
  uVar8 = param_3 & 0xffffffff;
  uVar4 = wcstoull(pbVar7);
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
    FUN_14000b480((undefined8 *)&local_47,plVar6,uVar8,param_4);
  }
  if (local_50 - (longlong)pbVar7 == 0) {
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
    puVar5 = (undefined8 *)FUN_14000de80((undefined8 *)&local_47,plVar6,uVar8,param_4);
    if ((local_48 & 1) != 0) {
      FUN_140004d10((void *)CONCAT17(uStack_31,CONCAT16(uStack_32,CONCAT15(uStack_33,local_38))));
    }
                    /* WARNING: Subroutine does not return */
    FUN_14000e9f0(puVar5,plVar6,in_XMM2_Qa,param_4);
  }
  if (param_2 != (longlong *)0x0) {
    *param_2 = local_50 - (longlong)pbVar7 >> 1;
  }
  return uVar4;
}

