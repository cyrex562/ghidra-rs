
undefined8 FUN_14000bda0(byte *param_1,longlong *param_2,ulonglong param_3,undefined8 param_4)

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
  undefined1 local_43;
  undefined6 local_42;
  undefined1 uStack_3c;
  undefined1 uStack_3b;
  undefined2 uStack_3a;
  undefined4 local_38;
  undefined1 uStack_34;
  undefined1 uStack_33;
  undefined2 uStack_32;
  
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
  uVar4 = wcstoll(pbVar7);
  piVar3 = _errno();
  iVar2 = *piVar3;
  *piVar3 = iVar1;
  if (iVar2 == 0x22) {
    local_48 = 0x26;
    local_47 = 0x6c6f7473;
    local_43 = 0x6c;
    local_42 = 0x2074756f203a;
    uStack_3c = 0x6f;
    uStack_3b = 0x66;
    uStack_3a = 0x7220;
    local_38 = 0x65676e61;
    uStack_34 = 0;
                    /* WARNING: Subroutine does not return */
    FUN_14000b480((undefined8 *)&local_47,plVar6,uVar8,param_4);
  }
  if (local_50 - (longlong)pbVar7 == 0) {
    local_48 = 0x28;
    local_47 = 0x6c6f7473;
    local_43 = 0x6c;
    local_42 = 0x63206f6e203a;
    uStack_3c = 0x6f;
    uStack_3b = 0x6e;
    uStack_3a = 0x6576;
    local_38 = 0x6f697372;
    uStack_34 = 0x6e;
    uStack_33 = 0;
    puVar5 = (undefined8 *)FUN_14000de80((undefined8 *)&local_47,plVar6,uVar8,param_4);
    if ((local_48 & 1) != 0) {
      FUN_140004d10((void *)CONCAT26(uStack_32,CONCAT15(uStack_33,CONCAT14(uStack_34,local_38))));
    }
                    /* WARNING: Subroutine does not return */
    FUN_14000e9f0(puVar5,plVar6,in_XMM2_Qa,param_4);
  }
  if (param_2 != (longlong *)0x0) {
    *param_2 = local_50 - (longlong)pbVar7 >> 1;
  }
  return uVar4;
}

