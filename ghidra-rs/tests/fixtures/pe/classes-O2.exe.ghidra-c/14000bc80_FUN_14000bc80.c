
ulong FUN_14000bc80(byte *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  ulong uVar3;
  int *piVar4;
  longlong *in_RDX;
  wchar_t **_EndPtr;
  wchar_t *_Str;
  uint in_R8D;
  ulonglong uVar5;
  undefined8 in_R9;
  undefined8 uVar6;
  wchar_t *local_50;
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
  
  local_50 = (wchar_t *)0x0;
  if ((*param_1 & 1) == 0) {
    _Str = (wchar_t *)(param_1 + 2);
  }
  else {
    _Str = *(wchar_t **)(param_1 + 0x10);
  }
  piVar4 = _errno();
  iVar1 = *piVar4;
  piVar4 = _errno();
  *piVar4 = 0;
  _EndPtr = &local_50;
  uVar5 = (ulonglong)in_R8D;
  uVar3 = wcstoul(_Str,_EndPtr,in_R8D);
  piVar4 = _errno();
  iVar2 = *piVar4;
  *piVar4 = iVar1;
  if (iVar2 == 0x22) {
    local_48 = 0x26;
    local_47 = 0x756f7473;
    local_43 = 0x6c;
    local_42 = 0x2074756f203a;
    uStack_3c = 0x6f;
    uStack_3b = 0x66;
    uStack_3a = 0x7220;
    local_38 = 0x65676e61;
    uStack_34 = 0;
                    /* WARNING: Subroutine does not return */
    FUN_14000b480((undefined8 *)&local_47,_EndPtr,uVar5,in_R9);
  }
  if ((longlong)local_50 - (longlong)_Str == 0) {
    local_48 = 0x28;
    local_47 = 0x756f7473;
    local_43 = 0x6c;
    local_42 = 0x63206f6e203a;
    uStack_3c = 0x6f;
    uStack_3b = 0x6e;
    uStack_3a = 0x6576;
    local_38 = 0x6f697372;
    uStack_34 = 0x6e;
    uStack_33 = 0;
    uVar6 = FUN_14000de80((undefined8 *)&local_47,_EndPtr,uVar5,in_R9);
    if ((local_48 & 1) != 0) {
      uVar6 = FUN_140004d10((void *)CONCAT26(uStack_32,
                                             CONCAT15(uStack_33,CONCAT14(uStack_34,local_38))));
    }
                    /* WARNING: Subroutine does not return */
    FUN_14000e9f0(uVar6,param_2,param_3,param_4);
  }
  if (in_RDX != (longlong *)0x0) {
    *in_RDX = (longlong)local_50 - (longlong)_Str >> 1;
  }
  return uVar3;
}

