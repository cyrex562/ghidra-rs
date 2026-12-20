
double FUN_14000c0f0(byte *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  longlong *in_RDX;
  wchar_t **_EndPtr;
  wchar_t *_Str;
  undefined8 in_R8;
  undefined8 in_R9;
  double dVar4;
  undefined8 uVar5;
  wchar_t *local_58;
  byte local_50;
  undefined4 local_4f;
  undefined6 local_4b;
  undefined1 uStack_45;
  undefined4 uStack_44;
  undefined4 local_40;
  uint uStack_3c;
  
  local_58 = (wchar_t *)0x0;
  if ((*param_1 & 1) == 0) {
    _Str = (wchar_t *)(param_1 + 2);
  }
  else {
    _Str = *(wchar_t **)(param_1 + 0x10);
  }
  piVar3 = _errno();
  iVar1 = *piVar3;
  piVar3 = _errno();
  *piVar3 = 0;
  _EndPtr = &local_58;
  dVar4 = wcstod(_Str,_EndPtr);
  piVar3 = _errno();
  iVar2 = *piVar3;
  *piVar3 = iVar1;
  if (iVar2 == 0x22) {
    local_50 = 0x24;
    local_4f = 0x646f7473;
    local_4b = 0x2074756f203a;
    uStack_45 = 0x6f;
    uStack_44 = 0x61722066;
    local_40 = 0x65676e;
                    /* WARNING: Subroutine does not return */
    FUN_14000b480((undefined8 *)&local_4f,_EndPtr,in_R8,in_R9);
  }
  if ((longlong)local_58 - (longlong)_Str == 0) {
    local_50 = 0x26;
    local_4f = 0x646f7473;
    local_4b = 0x63206f6e203a;
    uStack_45 = 0x6f;
    uStack_44 = 0x7265766e;
    local_40 = 0x6e6f6973;
    uStack_3c = uStack_3c & 0xffffff00;
    uVar5 = FUN_14000de80((undefined8 *)&local_4f,_EndPtr,in_R8,in_R9);
    if ((local_50 & 1) != 0) {
      uVar5 = FUN_140004d10((void *)CONCAT44(uStack_3c,local_40));
    }
                    /* WARNING: Subroutine does not return */
    FUN_14000e9f0(uVar5,param_2,param_3,param_4);
  }
  if (in_RDX != (longlong *)0x0) {
    *in_RDX = (longlong)local_58 - (longlong)_Str >> 1;
  }
  return dVar4;
}

