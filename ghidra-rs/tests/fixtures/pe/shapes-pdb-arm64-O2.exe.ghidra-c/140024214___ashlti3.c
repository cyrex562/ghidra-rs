
ulong128 __ashlti3(ulong128 param_1,int param_2)

{
  undefined1 auVar1 [16];
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar2 = (ulonglong)param_1;
  uVar3 = (ulonglong)(uint)param_2;
  if (param_2 < 0x40) {
    if (param_2 != 0) {
      return CONCAT88(uVar2 >> ((ulonglong)(uint)-param_2 & 0x3f) |
                      SUB168((undefined1  [16])param_1 >> 0x40,0) << (uVar3 & 0x3f),
                      uVar2 << (uVar3 & 0x3f));
    }
  }
  else {
    auVar1._8_8_ = 0;
    auVar1._0_8_ = uVar2 << (uVar3 & 0x3f);
    param_1 = (ulong128)(auVar1 << 0x40);
  }
  return param_1;
}

