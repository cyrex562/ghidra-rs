
undefined1 (*) [10]
FUN_14000ec10(undefined1 (*param_1) [10],undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  byte *in_RDX;
  wchar_t *pwVar4;
  wchar_t *pwVar5;
  longlong *in_R8;
  longlong *plVar6;
  undefined8 in_R9;
  undefined8 uVar7;
  undefined1 local_78 [2] [10];
  undefined1 local_5c [10];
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
  if ((*in_RDX & 1) == 0) {
    pwVar5 = (wchar_t *)(in_RDX + 2);
  }
  else {
    pwVar5 = *(wchar_t **)(in_RDX + 0x10);
  }
  piVar3 = _errno();
  iVar1 = *piVar3;
  piVar3 = _errno();
  *piVar3 = 0;
  plVar6 = &local_50;
  pwVar4 = pwVar5;
  FUN_1400392a0(local_78,pwVar5,plVar6);
  local_5c = local_78[0];
  piVar3 = _errno();
  iVar2 = *piVar3;
  *piVar3 = iVar1;
  if (iVar2 == 0x22) {
    local_48 = 0x26;
    local_47 = 0x6c6f7473;
    local_43 = 100;
    local_42 = 0x2074756f203a;
    uStack_3c = 0x6f;
    uStack_3b = 0x66;
    uStack_3a = 0x7220;
    local_38 = 0x65676e61;
    uStack_34 = 0;
                    /* WARNING: Subroutine does not return */
    FUN_14000de90((undefined8 *)&local_47,pwVar4,plVar6,in_R9);
  }
  if (local_50 - (longlong)pwVar5 == 0) {
    local_48 = 0x28;
    local_47 = 0x6c6f7473;
    local_43 = 100;
    local_42 = 0x63206f6e203a;
    uStack_3c = 0x6f;
    uStack_3b = 0x6e;
    uStack_3a = 0x6576;
    local_38 = 0x6f697372;
    uStack_34 = 0x6e;
    uStack_33 = 0;
    uVar7 = FUN_140010890((undefined8 *)&local_47,pwVar4,plVar6,in_R9);
    if ((local_48 & 1) != 0) {
      uVar7 = FUN_140007720((void *)CONCAT26(uStack_32,
                                             CONCAT15(uStack_33,CONCAT14(uStack_34,local_38))));
    }
                    /* WARNING: Subroutine does not return */
    FUN_140011400(uVar7,param_2,param_3,param_4);
  }
  if (in_R8 != (longlong *)0x0) {
    *in_R8 = local_50 - (longlong)pwVar5 >> 1;
  }
  *param_1 = local_5c;
  return param_1;
}

